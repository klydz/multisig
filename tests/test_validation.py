from __future__ import annotations

import pytest

from multisig_escrow.core import CodecError, ValidationError
from multisig_escrow.core.validation import (
    require_bool,
    require_bytes,
    require_hash,
    require_hex,
    require_identifier,
    require_int,
    require_json_depth,
    require_sequence,
    require_str,
)


def test_require_int() -> None:
    assert require_int(1, "x", 0, 2) == 1
    for value in (True, 1.0, "1", None):
        with pytest.raises(ValidationError):
            require_int(value, "x")
    with pytest.raises(ValidationError):
        require_int(0, "x", 1)
    with pytest.raises(ValidationError):
        require_int(3, "x", 0, 2)


def test_require_bool() -> None:
    assert require_bool(True, "x") is True
    with pytest.raises(ValidationError):
        require_bool(1, "x")


def test_require_str() -> None:
    assert require_str("abc", "x", 1, 3) == "abc"
    for value in (1, b"x", None):
        with pytest.raises(ValidationError):
            require_str(value, "x")
    with pytest.raises(ValidationError):
        require_str("", "x", 1)
    with pytest.raises(ValidationError):
        require_str("abcd", "x", 1, 3)
    with pytest.raises(ValidationError):
        require_str("é", "x", 1, 3, True)


def test_require_identifier() -> None:
    assert require_identifier("buyer_1", "x") == "buyer_1"
    for value in ("Buyer", "buyer one", "", "a" * 33):
        with pytest.raises(ValidationError):
            require_identifier(value, "x")


def test_require_bytes() -> None:
    assert require_bytes(b"ab", "x", 2) == b"ab"
    for value in ("ab", bytearray(b"ab"), None):
        with pytest.raises(ValidationError):
            require_bytes(value, "x")
    with pytest.raises(ValidationError):
        require_bytes(b"a", "x", 2)
    with pytest.raises(ValidationError):
        require_bytes(b"", "x", 1, 2)
    with pytest.raises(ValidationError):
        require_bytes(b"abc", "x", 0, 2)


def test_require_sequence() -> None:
    assert require_sequence((1, 2), "x", 1, 2) == (1, 2)
    for value in ("ab", b"ab", None, 1):
        with pytest.raises(ValidationError):
            require_sequence(value, "x")
    with pytest.raises(ValidationError):
        require_sequence((), "x", 1)
    with pytest.raises(ValidationError):
        require_sequence((1, 2, 3), "x", 1, 2)


def test_require_hex_and_hash() -> None:
    assert require_hex("00" * 32, "x", 64) == "00" * 32
    with pytest.raises(ValidationError):
        require_hex("AA" * 32, "x", 64)
    with pytest.raises(ValidationError):
        require_hex("zz" * 32, "x", 64)
    with pytest.raises(ValidationError):
        require_hash(b"a", "x")


def test_require_json_depth() -> None:
    require_json_depth({"a": [1, None, True]})
    deep: object = 1
    for _ in range(70):
        deep = [deep]
    with pytest.raises(CodecError):
        require_json_depth(deep)
    with pytest.raises(CodecError):
        require_json_depth({1: 2})
    with pytest.raises(CodecError):
        require_json_depth(object())
