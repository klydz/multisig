from __future__ import annotations

import pytest

from multisig_escrow.core import MAX_UINT256, ValidationError
from multisig_escrow.evm import Erc20Asset, EvmAddress, NativeAsset

TOKEN = EvmAddress.parse("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")


def test_native_asset() -> None:
    asset = NativeAsset(1)
    assert asset.chain_id == 1
    assert asset.symbol == "ETH"
    assert asset.decimals == 18
    assert asset.to_canonical() == {
        "chain_id": 1,
        "symbol": "ETH",
        "decimals": 18,
    }
    asset.validate_amount(1)
    asset.validate_amount(MAX_UINT256)
    custom = NativeAsset(137, "MATIC", 18)
    assert custom.to_canonical()["symbol"] == "MATIC"


def test_native_asset_rejects_bad_fields() -> None:
    for chain_id in (0, -1, True, "1"):
        with pytest.raises(ValidationError):
            NativeAsset(chain_id)  # type: ignore[arg-type]
    for symbol in ("", "X" * 33, 1, "Ξ"):
        with pytest.raises(ValidationError):
            NativeAsset(1, symbol)  # type: ignore[arg-type]
    for decimals in (-1, 256, True, "18"):
        with pytest.raises(ValidationError):
            NativeAsset(1, "ETH", decimals)  # type: ignore[arg-type]
    asset = NativeAsset(1)
    for amount in (0, -1, True, "1", MAX_UINT256 + 1):
        with pytest.raises(ValidationError):
            asset.validate_amount(amount)  # type: ignore[arg-type]


def test_erc20_asset() -> None:
    asset = Erc20Asset(1, TOKEN, "USDC", 6)
    assert asset.chain_id == 1
    assert asset.address == TOKEN
    assert asset.symbol == "USDC"
    assert asset.decimals == 6
    assert asset.to_canonical() == {
        "chain_id": 1,
        "address": TOKEN.value,
        "symbol": "USDC",
        "decimals": 6,
    }
    asset.validate_amount(1)
    asset.validate_amount(MAX_UINT256)


def test_erc20_asset_rejects_bad_fields() -> None:
    with pytest.raises(ValidationError):
        Erc20Asset(1, EvmAddress.zero(), "USDC", 6)
    with pytest.raises(ValidationError):
        Erc20Asset(1, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USDC", 6)  # type: ignore[arg-type]
    for chain_id in (0, -1, True):
        with pytest.raises(ValidationError):
            Erc20Asset(chain_id, TOKEN, "USDC", 6)  # type: ignore[arg-type]
    for symbol in ("", "X" * 33, 1):
        with pytest.raises(ValidationError):
            Erc20Asset(1, TOKEN, symbol, 6)  # type: ignore[arg-type]
    for decimals in (-1, 256, True):
        with pytest.raises(ValidationError):
            Erc20Asset(1, TOKEN, "USDC", decimals)  # type: ignore[arg-type]
    asset = Erc20Asset(1, TOKEN, "USDC", 6)
    for amount in (0, -1, True, MAX_UINT256 + 1):
        with pytest.raises(ValidationError):
            asset.validate_amount(amount)  # type: ignore[arg-type]
