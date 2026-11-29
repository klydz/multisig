from __future__ import annotations

import pytest

from multisig_escrow.bitcoin import (
    BitcoinNetwork,
    build_multisig_descriptor,
    descriptor_address,
    descriptor_checksum,
    descriptor_redeem_script,
    descriptor_script_pubkey,
    descriptor_witness_script,
    parse_descriptor,
    sort_public_keys,
    validate_descriptor_checksum,
    with_checksum,
)
from multisig_escrow.core import ValidationError
from tests.bitcoin_vectors import (
    MAIN_ADDRESS,
    MAIN_DESCRIPTOR,
    MAIN_DESCRIPTOR_CHECKSUM,
    MAIN_NESTED_ADDRESS,
    MAIN_NESTED_SCRIPT_PUBKEY,
    MAIN_SCRIPT_PUBKEY,
    MAIN_WITNESS_SCRIPT,
    REGTEST_ADDRESS,
    TEST_ADDRESS,
    TEST_DESCRIPTOR,
    TEST_DESCRIPTOR_CHECKSUM,
)
from tests.test_bitcoin_keys import main_signers


def test_bip380_checksum_vector() -> None:
    assert descriptor_checksum("raw(deadbeef)") == "89f8spxm"
    assert with_checksum("raw(deadbeef)") == "raw(deadbeef)#89f8spxm"
    assert validate_descriptor_checksum("raw(deadbeef)#89f8spxm") == "raw(deadbeef)"


def test_descriptor_checksum_validation() -> None:
    assert descriptor_checksum(MAIN_DESCRIPTOR) == MAIN_DESCRIPTOR_CHECKSUM
    assert with_checksum(MAIN_DESCRIPTOR).endswith(f"#{MAIN_DESCRIPTOR_CHECKSUM}")
    with pytest.raises(ValidationError):
        validate_descriptor_checksum(MAIN_DESCRIPTOR)
    with pytest.raises(ValidationError):
        validate_descriptor_checksum(MAIN_DESCRIPTOR + "#00000000")
    with pytest.raises(ValidationError):
        validate_descriptor_checksum("raw(deadbeef)#89f8spx")


def test_descriptor_address_and_scripts() -> None:
    full = with_checksum(MAIN_DESCRIPTOR)
    assert descriptor_address(full, BitcoinNetwork.MAINNET) == MAIN_ADDRESS
    assert descriptor_script_pubkey(full).hex() == MAIN_SCRIPT_PUBKEY
    assert descriptor_witness_script(full).hex() == MAIN_WITNESS_SCRIPT
    assert descriptor_redeem_script(full) is None


def test_nested_descriptor() -> None:
    full = with_checksum(f"sh({MAIN_DESCRIPTOR})")
    assert descriptor_address(full, BitcoinNetwork.MAINNET) == MAIN_NESTED_ADDRESS
    assert descriptor_script_pubkey(full).hex() == MAIN_NESTED_SCRIPT_PUBKEY
    assert descriptor_redeem_script(full) is not None


def test_testnet_and_regtest_vectors() -> None:
    full = with_checksum(TEST_DESCRIPTOR)
    assert descriptor_checksum(TEST_DESCRIPTOR) == TEST_DESCRIPTOR_CHECKSUM
    assert descriptor_address(full, BitcoinNetwork.TESTNET) == TEST_ADDRESS
    assert descriptor_address(full, BitcoinNetwork.SIGNET) == TEST_ADDRESS
    assert descriptor_address(full, BitcoinNetwork.REGTEST) == REGTEST_ADDRESS


def test_build_multisig_descriptor() -> None:
    signers = main_signers()
    assert build_multisig_descriptor(2, signers) == MAIN_DESCRIPTOR
    assert build_multisig_descriptor(2, signers, True) == f"sh({MAIN_DESCRIPTOR})"
    with pytest.raises(ValidationError):
        build_multisig_descriptor(1, signers)
    with pytest.raises(ValidationError):
        build_multisig_descriptor(4, signers)
    with pytest.raises(ValidationError):
        build_multisig_descriptor(2, (object(),))  # type: ignore[arg-type]


def test_parse_descriptor_requires_checksum() -> None:
    full = with_checksum(MAIN_DESCRIPTOR)
    assert parse_descriptor(full) is not None
    assert parse_descriptor(MAIN_DESCRIPTOR, require_checksum=False) is not None
    with pytest.raises(ValidationError):
        parse_descriptor(MAIN_DESCRIPTOR)


def test_bip67_sorting_vector() -> None:
    keys = (
        bytes.fromhex("02ff12471208c14bd580709cb2358d98975247d8765f92bc25eab3b2763ed605f8"),
        bytes.fromhex("02fe6f0a5a297eb38c391581c4413e084773ea23954d93f7753db7dc0adc188b2f"),
    )
    assert sort_public_keys(keys) == (
        bytes.fromhex("02fe6f0a5a297eb38c391581c4413e084773ea23954d93f7753db7dc0adc188b2f"),
        bytes.fromhex("02ff12471208c14bd580709cb2358d98975247d8765f92bc25eab3b2763ed605f8"),
    )
    with pytest.raises(ValidationError):
        sort_public_keys((keys[0], keys[0]))
    with pytest.raises(ValidationError):
        sort_public_keys((b"\x04" + keys[0][1:],))


def test_build_rejects_non_signer() -> None:
    with pytest.raises(ValidationError):
        build_multisig_descriptor(2, (object(), object()))  # type: ignore[arg-type]


def test_checksum_rejects_bad_character() -> None:
    with pytest.raises(ValidationError):
        descriptor_checksum("raw(\x00)")
    with pytest.raises(ValidationError):
        with_checksum("raw(\x00)")


def test_bare_public_key_descriptor() -> None:
    keys = (
        "02fe6f0a5a297eb38c391581c4413e084773ea23954d93f7753db7dc0adc188b2f",
        "02ff12471208c14bd580709cb2358d98975247d8765f92bc25eab3b2763ed605f8",
    )
    body = f"wsh(sortedmulti(2,{keys[0]},{keys[1]}))"
    witness = descriptor_witness_script(with_checksum(body))
    assert witness.hex().startswith("5221")


def test_unsorted_multi_descriptor() -> None:
    keys = (
        "02fe6f0a5a297eb38c391581c4413e084773ea23954d93f7753db7dc0adc188b2f",
        "02ff12471208c14bd580709cb2358d98975247d8765f92bc25eab3b2763ed605f8",
    )
    body = f"wsh(multi(2,{keys[0]},{keys[1]}))"
    witness = descriptor_witness_script(with_checksum(body))
    assert witness.hex().startswith("5221")
