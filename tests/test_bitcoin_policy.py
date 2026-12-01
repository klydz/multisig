from __future__ import annotations

import pytest

from multisig_escrow.bitcoin import (
    BitcoinNetwork,
    BitcoinPolicy,
    BtcSigner,
)
from multisig_escrow.core import NetworkMismatchError, PolicyError, ValidationError
from tests.bitcoin_vectors import (
    MAIN_ADDRESS,
    MAIN_DESCRIPTOR,
    MAIN_DESCRIPTOR_CHECKSUM,
    MAIN_NESTED_ADDRESS,
    MAIN_NESTED_SCRIPT_PUBKEY,
    MAIN_SCRIPT_PUBKEY,
    TEST_ADDRESS,
    TEST_FINGERPRINTS,
    TEST_NESTED_ADDRESS,
    TEST_PATHS,
    TEST_XPUBS,
)
from tests.test_bitcoin_keys import main_signers


def test_policy_native() -> None:
    policy = BitcoinPolicy(2, main_signers(), BitcoinNetwork.MAINNET)
    assert policy.descriptor() == f"{MAIN_DESCRIPTOR}#{MAIN_DESCRIPTOR_CHECKSUM}"
    assert policy.descriptor_checksum() == MAIN_DESCRIPTOR_CHECKSUM
    assert policy.address() == MAIN_ADDRESS
    assert policy.script_pubkey().hex() == MAIN_SCRIPT_PUBKEY
    assert policy.witness_script().hex() == policy.witness_script().hex()
    assert policy.redeem_script() is None
    assert policy.chain.network is BitcoinNetwork.MAINNET
    assert policy.summary().endswith(MAIN_ADDRESS)


def test_policy_nested() -> None:
    policy = BitcoinPolicy(2, main_signers(), BitcoinNetwork.MAINNET, True)
    assert policy.address() == MAIN_NESTED_ADDRESS
    assert policy.script_pubkey().hex() == MAIN_NESTED_SCRIPT_PUBKEY
    assert policy.redeem_script() is not None
    assert policy.descriptor().startswith("sh(wsh(")


def test_policy_testnet() -> None:
    signers = tuple(
        BtcSigner(xpub, bytes.fromhex(fingerprint), "", path, BitcoinNetwork.TESTNET)
        for xpub, fingerprint, path in zip(
            TEST_XPUBS,
            TEST_FINGERPRINTS,
            TEST_PATHS,
            strict=True,
        )
    )
    policy = BitcoinPolicy(2, signers, BitcoinNetwork.TESTNET)
    assert policy.address() == TEST_ADDRESS
    signet_signers = tuple(
        BtcSigner(xpub, bytes.fromhex(fingerprint), "", path, BitcoinNetwork.SIGNET)
        for xpub, fingerprint, path in zip(
            TEST_XPUBS,
            TEST_FINGERPRINTS,
            TEST_PATHS,
            strict=True,
        )
    )
    policy_signet = BitcoinPolicy(2, signet_signers, BitcoinNetwork.SIGNET)
    assert policy_signet.address() == TEST_ADDRESS
    nested = BitcoinPolicy(2, signers, BitcoinNetwork.TESTNET, True)
    assert nested.address() == TEST_NESTED_ADDRESS


def test_policy_canonical() -> None:
    policy = BitcoinPolicy(2, main_signers(), BitcoinNetwork.MAINNET)
    data = policy.to_canonical()
    assert data["threshold"] == 2
    assert data["network"] == "mainnet"
    assert len(data["signers"]) == 3


def test_policy_validation() -> None:
    signers = main_signers()
    with pytest.raises(PolicyError):
        BitcoinPolicy(1, signers, BitcoinNetwork.MAINNET)
    with pytest.raises(PolicyError):
        BitcoinPolicy(4, signers, BitcoinNetwork.MAINNET)
    with pytest.raises(ValidationError):
        BitcoinPolicy(2, (signers[0], signers[1]), BitcoinNetwork.MAINNET, 1)  # type: ignore[arg-type]
    with pytest.raises(PolicyError):
        BitcoinPolicy(2, (signers[0], signers[0]), BitcoinNetwork.MAINNET)
    with pytest.raises(NetworkMismatchError):
        BitcoinPolicy(2, signers, BitcoinNetwork.TESTNET)
    with pytest.raises(ValidationError):
        BitcoinPolicy(2, (object(), object()), BitcoinNetwork.MAINNET)  # type: ignore[arg-type]
