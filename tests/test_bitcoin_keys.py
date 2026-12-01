from __future__ import annotations

import pytest

from multisig_escrow.bitcoin import (
    BitcoinChain,
    BitcoinNetwork,
    BtcSigner,
    network_data,
)
from multisig_escrow.core import NetworkMismatchError, ValidationError
from tests.bitcoin_vectors import (
    MAIN_FINGERPRINTS,
    MAIN_PATHS,
    MAIN_PUBKEYS,
    MAIN_XPUBS,
    TEST_FINGERPRINTS,
    TEST_XPUBS,
)


def signer(
    xpub: str,
    fingerprint: str,
    path: str,
    network: BitcoinNetwork,
) -> BtcSigner:
    return BtcSigner(xpub, bytes.fromhex(fingerprint), "", path, network)


def main_signers() -> tuple[BtcSigner, ...]:
    return tuple(
        signer(xpub, fingerprint, path, BitcoinNetwork.MAINNET)
        for xpub, fingerprint, path in zip(
            MAIN_XPUBS,
            MAIN_FINGERPRINTS,
            MAIN_PATHS,
            strict=True,
        )
    )


def test_bitcoin_chain() -> None:
    assert BitcoinChain.mainnet().to_canonical() == {
        "kind": "bitcoin",
        "network": "mainnet",
    }
    assert BitcoinChain.testnet().network is BitcoinNetwork.TESTNET
    assert BitcoinChain.signet().network is BitcoinNetwork.SIGNET
    assert BitcoinChain.regtest().network is BitcoinNetwork.REGTEST
    assert network_data(BitcoinNetwork.MAINNET)["bech32"] == "bc"


def test_signer_public_keys() -> None:
    for item, expected in zip(main_signers(), MAIN_PUBKEYS, strict=True):
        signer = item
        assert signer.public_key().hex() == expected
        assert signer.descriptor_key().startswith("[")
        assert signer.derivation_path() == (0, int(signer.derive_path.split("/")[1]))


def _account_signer() -> BtcSigner:
    from embit import bip32

    root = bip32.HDKey.from_seed(b"\x01" * 32)
    key = root.derive("m/48'/0'/0'/2'").to_public()
    return BtcSigner(
        key.to_base58(),
        root.my_fingerprint,
        "m/48'/0'/0'/2'",
        "0/0",
        BitcoinNetwork.MAINNET,
    )


def test_signer_descriptor_key() -> None:
    signer = _account_signer()
    assert signer.descriptor_key().startswith("[4ba43603/48'/0'/0'/2']")
    assert signer.descriptor_key().endswith("/0/0")
    assert signer.derivation_path()[:4] == (0x80000030, 0x80000000, 0x80000000, 0x80000002)


def test_signer_origin_depth_must_match_xpub() -> None:
    with pytest.raises(ValidationError):
        BtcSigner(
            MAIN_XPUBS[0],
            bytes.fromhex(MAIN_FINGERPRINTS[0]),
            "m/48'/0'/0'/2'",
            "0/0",
            BitcoinNetwork.MAINNET,
        )


def test_signer_canonical() -> None:
    signer = main_signers()[0]
    data = signer.to_canonical()
    assert data["network"] == "mainnet"
    assert data["origin_path"] == ""
    assert data["derive_path"] == "0/0"


def test_signer_network_validation() -> None:
    with pytest.raises(NetworkMismatchError):
        signer(TEST_XPUBS[0], TEST_FINGERPRINTS[0], "0/0", BitcoinNetwork.MAINNET)
    with pytest.raises(NetworkMismatchError):
        signer(MAIN_XPUBS[0], MAIN_FINGERPRINTS[0], "0/0", BitcoinNetwork.TESTNET)
    assert signer(
        TEST_XPUBS[0],
        TEST_FINGERPRINTS[0],
        "0/0",
        BitcoinNetwork.SIGNET,
    ).network is BitcoinNetwork.SIGNET
    assert signer(
        TEST_XPUBS[0],
        TEST_FINGERPRINTS[0],
        "0/0",
        BitcoinNetwork.REGTEST,
    ).network is BitcoinNetwork.REGTEST


def test_signer_rejects_bad_paths() -> None:
    for path in ("0h/0", "m/0/0/", "m/0/*", "0/-1", "0/2147483648"):
        with pytest.raises(ValidationError):
            signer(MAIN_XPUBS[0], MAIN_FINGERPRINTS[0], path, BitcoinNetwork.MAINNET)


def test_signer_rejects_bad_fingerprint() -> None:
    with pytest.raises(ValidationError):
        BtcSigner(MAIN_XPUBS[0], b"\x00", "", "0/0", BitcoinNetwork.MAINNET)
    with pytest.raises(ValidationError):
        signer(MAIN_XPUBS[0], "00000000", "0/0", BitcoinNetwork.MAINNET)


def test_signer_rejects_bad_xpub() -> None:
    with pytest.raises(ValidationError):
        signer("xpubbad", MAIN_FINGERPRINTS[0], "0/0", BitcoinNetwork.MAINNET)
    with pytest.raises(ValidationError):
        signer(MAIN_XPUBS[0][:-1], MAIN_FINGERPRINTS[0], "0/0", BitcoinNetwork.MAINNET)


def test_signer_origin_allows_hardened() -> None:
    signer = _account_signer()
    assert signer.descriptor_key().startswith("[4ba43603/48'/0'/0'/2']")


def test_signer_network_type() -> None:
    with pytest.raises(ValidationError):
        BtcSigner(MAIN_XPUBS[0], bytes.fromhex(MAIN_FINGERPRINTS[0]), "", "0/0", "mainnet")  # type: ignore[arg-type]
