from __future__ import annotations

import pytest

from multisig_escrow.bitcoin import (
    BitcoinNetwork,
    BtcPayout,
    address_to_script,
    descriptor_redeem_script,
    descriptor_witness_script,
    script_to_address,
    sort_public_keys,
    with_checksum,
)
from multisig_escrow.bitcoin.keys import BtcSigner, network_data
from multisig_escrow.core import NetworkMismatchError, ValidationError
from tests.bitcoin_vectors import (
    MAIN_ADDRESS,
    MAIN_FINGERPRINTS,
    MAIN_XPUBS,
    TEST_ADDRESS,
)


def test_non_segwit_network_mismatch() -> None:
    with pytest.raises(NetworkMismatchError):
        address_to_script("1BoatSLRHtKNngkdXEeobR76b53LETtpyT", BitcoinNetwork.TESTNET)


def test_mixed_case_bech32() -> None:
    mixed = MAIN_ADDRESS[0].upper() + MAIN_ADDRESS[1:]
    with pytest.raises(ValidationError):
        address_to_script(mixed, BitcoinNetwork.MAINNET)


def test_bad_script_bytes() -> None:
    with pytest.raises(ValidationError):
        script_to_address(b"\x6a\x00", BitcoinNetwork.MAINNET)
    with pytest.raises(ValidationError):
        script_to_address(b"", BitcoinNetwork.MAINNET)


def test_payout_validate_detects_tamper() -> None:
    payout = BtcPayout.from_address(MAIN_ADDRESS, BitcoinNetwork.MAINNET)
    object.__setattr__(payout, "script_pubkey", TEST_ADDRESS.encode())
    with pytest.raises(ValidationError):
        payout.validate()


def test_payout_from_wrong_network() -> None:
    with pytest.raises(NetworkMismatchError):
        BtcPayout.from_address(MAIN_ADDRESS, BitcoinNetwork.TESTNET)


def test_sort_public_keys_edges() -> None:
    with pytest.raises(ValidationError):
        sort_public_keys(())
    with pytest.raises(ValidationError):
        sort_public_keys((b"\x02" + b"\x00" * 32,))


def test_descriptor_non_multisig() -> None:
    body = f"wsh(pk([{MAIN_FINGERPRINTS[0]}]{MAIN_XPUBS[0]}))"
    with pytest.raises(ValidationError):
        descriptor_witness_script(with_checksum(body))


def test_descriptor_wildcard() -> None:
    body = (
        f"wsh(sortedmulti(2,[{MAIN_FINGERPRINTS[0]}]{MAIN_XPUBS[0]}/0/*,"
        f"[{MAIN_FINGERPRINTS[1]}]{MAIN_XPUBS[1]}/1/*))"
    )
    with pytest.raises(ValidationError):
        descriptor_witness_script(with_checksum(body))


def test_descriptor_duplicate_keys() -> None:
    key = f"[{MAIN_FINGERPRINTS[0]}]{MAIN_XPUBS[0]}"
    body = f"wsh(sortedmulti(2,{key},{key}))"
    with pytest.raises(ValidationError):
        descriptor_witness_script(with_checksum(body))


def test_descriptor_checksum_errors() -> None:
    with pytest.raises(ValidationError):
        with_checksum("raw(Ü)")
    with pytest.raises(ValidationError):
        with_checksum("raw(deadbeef)#89f8spx")
    with pytest.raises(ValidationError):
        descriptor_redeem_script(with_checksum("not a descriptor"))


def test_network_data_type() -> None:
    with pytest.raises(ValidationError):
        network_data("mainnet")  # type: ignore[arg-type]


def test_bad_path_depth() -> None:
    deep = "/".join(["0"] * 256)
    with pytest.raises(ValidationError):
        BtcSigner(
            MAIN_XPUBS[0],
            bytes.fromhex(MAIN_FINGERPRINTS[0]),
            "",
            deep,
            BitcoinNetwork.MAINNET,
        )
    with pytest.raises(ValidationError):
        BtcSigner(
            MAIN_XPUBS[0],
            bytes.fromhex(MAIN_FINGERPRINTS[0]),
            "",
            "m//0",
            BitcoinNetwork.MAINNET,
        )


def test_bad_signer_network_type() -> None:
    with pytest.raises(ValidationError):
        network_data("test")  # type: ignore[arg-type]


def test_combined_path_depth() -> None:
    origin = "/".join(["0"] * 255)
    with pytest.raises(ValidationError):
        BtcSigner(
            MAIN_XPUBS[0],
            bytes.fromhex(MAIN_FINGERPRINTS[0]),
            origin,
            "0",
            BitcoinNetwork.MAINNET,
        )


def test_xpub_depth_plus_derive() -> None:
    from embit import bip32

    xpub = (
        "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy"
    )
    fingerprint = bip32.HDKey.from_base58(xpub).my_fingerprint
    deep = "/".join(["0"] * 251)
    with pytest.raises(ValidationError):
        BtcSigner(xpub, fingerprint, "", deep, BitcoinNetwork.MAINNET)
