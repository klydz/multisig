from __future__ import annotations

from dataclasses import replace

import pytest

from multisig_escrow.core import MAX_UINT256, ValidationError
from multisig_escrow.evm import (
    EIP712_DOMAIN_TYPE,
    EIP712_DOMAIN_TYPEHASH,
    SAFE_TX_TYPE,
    SAFE_TX_TYPEHASH,
    Eip712Domain,
    EvmAddress,
    SafeAccount,
    SafeTx,
    SafeVersion,
    digest,
    domain_separator,
    safe_tx_hash,
    safe_tx_struct_hash,
)

SAFE = EvmAddress.parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
TO = EvmAddress.parse("0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359")
OTHER = EvmAddress.parse("0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB")
OWNERS = (
    OTHER,
    EvmAddress.parse("0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"),
)

DOMAIN_SEPARATOR = "890b77f43fcf5ee31f3062bafe9342918d203ba5de4302893f5bcbcc2cef41ff"
STRUCT_HASH = "52bd4e9c9b0f7334b3ae4213ff28f18097b13646468cafec190dd047d5ed868f"
DIGEST = "022b9c6c349208bbdf21036de9748e791fbcd56f37b435df72fc96957aa8ce8f"
DATA_STRUCT = "571a011488926f4fac379f515400e717ce0246c37fe6ce0b59b5827d9ed0bd01"
DATA_DIGEST = "c206ec74d3e95dc55761bec274e2cd41e9f823a3f55d3dae8f56bcf41e5e48ef"
CHAIN_SEPARATOR = "df0ad794657a63b2d6326852f7fd67975a9ec1bbca3461eff76f31d6a5a0ea12"
CHAIN_DIGEST = "3748524e17744ceae7a13ac8bdfbf36070995137c2fb2c2207374b43d560bae2"


def domain(chain_id: int = 1) -> Eip712Domain:
    return Eip712Domain(chain_id, SAFE)


def tx() -> SafeTx:
    return SafeTx(TO, 10**18, b"", nonce=7)


def test_type_constants() -> None:
    assert EIP712_DOMAIN_TYPE == (
        "EIP712Domain(uint256 chainId,address verifyingContract)"
    )
    assert SAFE_TX_TYPE == (
        "SafeTx(address to,uint256 value,bytes data,uint8 operation,"
        "uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,"
        "address refundReceiver,uint256 nonce)"
    )
    assert EIP712_DOMAIN_TYPEHASH.hex() == (
        "47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218"
    )
    assert SAFE_TX_TYPEHASH.hex() == (
        "bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8"
    )


def test_known_domain_and_struct_vector() -> None:
    item = domain()
    safe_tx = tx()
    assert domain_separator(item).hex() == DOMAIN_SEPARATOR
    assert item.separator().hex() == DOMAIN_SEPARATOR
    assert safe_tx_struct_hash(safe_tx).hex() == STRUCT_HASH
    assert safe_tx_hash(item, safe_tx).hex() == DIGEST
    assert digest(item, safe_tx).hex() == DIGEST


def test_known_data_vector() -> None:
    item = domain()
    safe_tx = SafeTx(TO, 0, b"\x01\x02\x03", nonce=0)
    assert safe_tx_struct_hash(safe_tx).hex() == DATA_STRUCT
    assert safe_tx_hash(item, safe_tx).hex() == DATA_DIGEST


def test_chain_domain_vector() -> None:
    item = domain(137)
    safe_tx = tx()
    assert domain_separator(item).hex() == CHAIN_SEPARATOR
    assert safe_tx_hash(item, safe_tx).hex() == CHAIN_DIGEST


def test_domain_from_safe() -> None:
    safe = SafeAccount(SAFE, 1, OWNERS, 2, SafeVersion.V1_4_1)
    item = Eip712Domain.from_safe(safe)
    assert item == Eip712Domain(1, SAFE)
    assert item.to_canonical() == {
        "chain_id": 1,
        "verifying_contract": SAFE.value,
    }
    legacy = SafeAccount(SAFE, 1, OWNERS, 2, SafeVersion.V1_3_0)
    assert Eip712Domain.from_safe(legacy) == item


def test_domain_rejects_bad_fields() -> None:
    with pytest.raises(ValidationError):
        Eip712Domain(0, SAFE)
    with pytest.raises(ValidationError):
        Eip712Domain(-1, SAFE)
    with pytest.raises(ValidationError):
        Eip712Domain(True, SAFE)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Eip712Domain(MAX_UINT256 + 1, SAFE)
    with pytest.raises(ValidationError):
        Eip712Domain(1, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Eip712Domain(1, EvmAddress.zero())
    with pytest.raises(ValidationError):
        Eip712Domain.from_safe(object())  # type: ignore[arg-type]


def test_domain_and_hash_types() -> None:
    with pytest.raises(ValidationError):
        domain_separator(object())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        safe_tx_struct_hash(object())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        safe_tx_hash(object(), tx())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        safe_tx_hash(domain(), object())  # type: ignore[arg-type]


def test_field_binding() -> None:
    item = domain()
    base = tx()
    assert safe_tx_struct_hash(replace(base, to=OTHER)) != safe_tx_struct_hash(base)
    assert safe_tx_struct_hash(replace(base, value=1)) != safe_tx_struct_hash(base)
    assert safe_tx_struct_hash(replace(base, data=b"\x01")) != safe_tx_struct_hash(base)
    assert safe_tx_struct_hash(replace(base, nonce=8)) != safe_tx_struct_hash(base)
    assert domain_separator(domain(2)) != domain_separator(item)
    assert domain_separator(Eip712Domain(1, OTHER)) != domain_separator(item)
    assert safe_tx_hash(domain(2), base) != safe_tx_hash(item, base)


def test_no_signature_or_calldata_logic() -> None:
    from multisig_escrow.evm import eip712 as module

    for name in (
        "recover",
        "recover_owner",
        "parse_signature",
        "exec_transaction",
        "execution_calldata",
        "encode_transfer",
    ):
        assert not hasattr(module, name)
