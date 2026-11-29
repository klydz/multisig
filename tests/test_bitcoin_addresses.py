from __future__ import annotations

import pytest

from multisig_escrow.bitcoin import (
    BitcoinNetwork,
    BtcPayout,
    address_to_script,
    script_to_address,
)
from multisig_escrow.core import NetworkMismatchError, ValidationError
from tests.bitcoin_vectors import (
    MAIN_ADDRESS,
    MAIN_SCRIPT_PUBKEY,
    REGTEST_ADDRESS,
    TEST_ADDRESS,
)


def test_address_round_trip() -> None:
    script = address_to_script(MAIN_ADDRESS, BitcoinNetwork.MAINNET)
    assert script.hex() == MAIN_SCRIPT_PUBKEY
    assert script_to_address(script, BitcoinNetwork.MAINNET) == MAIN_ADDRESS


def test_p2pkh_round_trip() -> None:
    address = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
    script = address_to_script(address, BitcoinNetwork.MAINNET)
    assert script_to_address(script, BitcoinNetwork.MAINNET) == address


def test_network_mismatch() -> None:
    with pytest.raises(NetworkMismatchError):
        address_to_script(MAIN_ADDRESS, BitcoinNetwork.TESTNET)
    with pytest.raises(NetworkMismatchError):
        address_to_script(TEST_ADDRESS, BitcoinNetwork.MAINNET)


def test_regtest_address() -> None:
    script = address_to_script(REGTEST_ADDRESS, BitcoinNetwork.REGTEST)
    assert script_to_address(script, BitcoinNetwork.REGTEST) == REGTEST_ADDRESS


def test_payout() -> None:
    payout = BtcPayout.from_address(MAIN_ADDRESS, BitcoinNetwork.MAINNET)
    assert payout.chain.network is BitcoinNetwork.MAINNET
    assert payout.display() == MAIN_ADDRESS
    assert payout.script_pubkey.hex() == MAIN_SCRIPT_PUBKEY
    payout.validate()
    assert payout.to_canonical()["address"] == MAIN_ADDRESS


def test_payout_rejects_script_mismatch() -> None:
    with pytest.raises(ValidationError):
        BtcPayout(MAIN_ADDRESS, BitcoinNetwork.MAINNET, b"\x00" * 34)


def test_payout_rejects_bad_address() -> None:
    with pytest.raises(ValidationError):
        BtcPayout.from_address("not an address", BitcoinNetwork.MAINNET)
    with pytest.raises(ValidationError):
        BtcPayout.from_address(MAIN_ADDRESS + " ", BitcoinNetwork.MAINNET)


def test_bad_script_type() -> None:
    with pytest.raises(ValidationError):
        script_to_address(b"\x6a\x00", BitcoinNetwork.MAINNET)


def test_bip350_vectors() -> None:
    cases = (
        (
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
            BitcoinNetwork.MAINNET,
            "0014751e76e8199196d454941c45d1b3a323f1433bd6",
        ),
        (
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
            BitcoinNetwork.MAINNET,
            "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        ),
        (
            "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
            BitcoinNetwork.TESTNET,
            "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
        ),
    )
    for address, network, script_hex in cases:
        script = address_to_script(address, network)
        assert script.hex() == script_hex
        assert script_to_address(script, network) == address.lower()


def test_bip350_mixed_case_rejected() -> None:
    with pytest.raises(ValidationError):
        address_to_script(
            "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq",
            BitcoinNetwork.TESTNET,
        )
