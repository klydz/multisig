from __future__ import annotations

import pytest

from multisig_escrow.core import (
    MAX_BTC_SATS,
    MAX_UINT256,
    ValidationError,
    validate_amount,
    validate_overfunding,
)
from tests.fakes import FakeAsset


def test_amount_valid() -> None:
    assert validate_amount(1, FakeAsset()) == 1
    assert validate_amount(MAX_BTC_SATS, FakeAsset()) == MAX_BTC_SATS


def test_amount_rejects_bad_values() -> None:
    for value in (0, -1, True, 1.5, "1", None):
        with pytest.raises(ValidationError):
            validate_amount(value, FakeAsset())  # type: ignore[arg-type]


def test_amount_rejects_asset_limit() -> None:
    with pytest.raises(ValidationError):
        validate_amount(MAX_BTC_SATS + 1, FakeAsset())


def test_overfunding() -> None:
    assert validate_overfunding(0) == 0
    assert validate_overfunding(MAX_UINT256) == MAX_UINT256
    for value in (-1, True, 1.5, "1"):
        with pytest.raises(ValidationError):
            validate_overfunding(value)  # type: ignore[arg-type]
