from __future__ import annotations

import inspect

import pytest
from eth_abi.abi import decode, encode
from eth_keys import keys
from eth_utils.crypto import keccak

from multisig_escrow.core import SignatureError, ValidationError
from multisig_escrow.evm import (
    ERC20_TRANSFER_SELECTOR,
    ERC20_TRANSFER_SIGNATURE,
    EXEC_TRANSACTION_SELECTOR,
    EXEC_TRANSACTION_SIGNATURE,
    NATIVE_TRANSFER_DATA,
    SECP256K1_N,
    Eip712Domain,
    EvmAddress,
    SafeAccount,
    SafeApproval,
    SafeTx,
    SafeVersion,
    approval_bytes,
    encode_erc20_transfer,
    encode_exec_transaction,
    safe_tx_hash,
)

PRIVATE_KEYS = tuple(keys.PrivateKey(bytes([seed]) * 32) for seed in (1, 2, 3))
OWNERS = tuple(
    EvmAddress.parse(key.public_key.to_checksum_address()) for key in PRIVATE_KEYS
)
SAFE_ADDRESS = EvmAddress.parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
PAYOUT = EvmAddress.parse("0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359")
TOKEN = EvmAddress.parse("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
SAFE = SafeAccount(SAFE_ADDRESS, 1, OWNERS, 2, SafeVersion.V1_4_1)
DOMAIN = Eip712Domain.from_safe(SAFE)
NATIVE_TX = SafeTx(PAYOUT, 10**18, b"", nonce=7)
ERC20_TX = SafeTx(TOKEN, 0, encode_erc20_transfer(PAYOUT, 123_456), nonce=8)
NATIVE_CALL_HASH = "db91d699fe63a981e51ee231a56946044223f9ae6fa1e9099f9b3ae4e90d5ccd"
ERC20_CALL_HASH = "cf0f06c597fed3f52632d561aa95def2b982d2a57f0e0d9d068c05551ba29411"
ERC20_TRANSFER_HEX = (
    "a9059cbb"
    "000000000000000000000000fb6916095ca1df60bb79ce92ce3ea74c37c5d359"
    "000000000000000000000000000000000000000000000000000000000001e240"
)
EXEC_TYPES = (
    "address",
    "uint256",
    "bytes",
    "uint8",
    "uint256",
    "uint256",
    "uint256",
    "address",
    "address",
    "bytes",
)


def signatures(digest: bytes) -> bytes:
    raw = tuple(
        PRIVATE_KEYS[index].sign_msg_hash(digest).to_bytes() for index in (0, 1)
    )
    return approval_bytes(SAFE, digest, raw)


def test_selectors_and_signatures() -> None:
    assert EXEC_TRANSACTION_SIGNATURE == (
        "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,"
        "address,address,bytes)"
    )
    assert ERC20_TRANSFER_SIGNATURE == "transfer(address,uint256)"
    assert EXEC_TRANSACTION_SELECTOR.hex() == "6a761202"
    assert ERC20_TRANSFER_SELECTOR.hex() == "a9059cbb"


def test_native_transfer_data() -> None:
    assert NATIVE_TRANSFER_DATA == b""


def test_erc20_transfer_known_vector() -> None:
    data = encode_erc20_transfer(PAYOUT, 123_456)
    assert data.hex() == ERC20_TRANSFER_HEX
    assert data[:4] == ERC20_TRANSFER_SELECTOR
    assert encode_erc20_transfer(PAYOUT, 123_456) == data
    to_raw, amount = decode(("address", "uint256"), data[4:])
    assert EvmAddress.parse(to_raw) == PAYOUT
    assert amount == 123_456


def test_erc20_transfer_rejects_bad_fields() -> None:
    with pytest.raises(ValidationError):
        encode_erc20_transfer(EvmAddress.zero(), 1)
    with pytest.raises(ValidationError):
        encode_erc20_transfer("0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359", 1)  # type: ignore[arg-type]
    for amount in (0, -1, True, "1"):
        with pytest.raises(ValidationError):
            encode_erc20_transfer(PAYOUT, amount)  # type: ignore[arg-type]


def test_native_exec_known_vector() -> None:
    sigs = signatures(safe_tx_hash(DOMAIN, NATIVE_TX))
    calldata = encode_exec_transaction(NATIVE_TX, sigs)
    assert calldata[:4] == EXEC_TRANSACTION_SELECTOR
    assert keccak(calldata).hex() == NATIVE_CALL_HASH
    fields = decode(EXEC_TYPES, calldata[4:])
    assert EvmAddress.parse(fields[0]) == PAYOUT
    assert fields[1] == 10**18
    assert fields[2] == b""
    assert fields[3] == 0
    assert fields[4] == fields[5] == fields[6] == 0
    assert fields[7] == EvmAddress.zero().value
    assert fields[8] == EvmAddress.zero().value
    assert fields[9] == sigs


def test_erc20_exec_known_vector() -> None:
    sigs = signatures(safe_tx_hash(DOMAIN, ERC20_TX))
    calldata = encode_exec_transaction(ERC20_TX, sigs)
    assert keccak(calldata).hex() == ERC20_CALL_HASH
    fields = decode(EXEC_TYPES, calldata[4:])
    assert EvmAddress.parse(fields[0]) == TOKEN
    assert fields[1] == 0
    assert fields[2] == ERC20_TX.data
    assert fields[3:7] == (0, 0, 0, 0)
    assert fields[7] == EvmAddress.zero().value
    assert fields[8] == EvmAddress.zero().value
    assert fields[9] == sigs


def test_exec_accepts_approvals_and_normalizes() -> None:
    digest = safe_tx_hash(DOMAIN, NATIVE_TX)
    approvals = tuple(
        SafeApproval(PRIVATE_KEYS[index].sign_msg_hash(digest).to_bytes())
        for index in (1, 0)
    )
    calldata = encode_exec_transaction(NATIVE_TX, approvals)
    fields = decode(EXEC_TYPES, calldata[4:])
    encoded_signatures = fields[9]
    assert len(encoded_signatures) == 130
    assert encoded_signatures[64] in (27, 28)
    assert encoded_signatures[-1] in (27, 28)


def test_exec_rejects_arbitrary_inner_calldata() -> None:
    digest = safe_tx_hash(DOMAIN, NATIVE_TX)
    sigs = signatures(digest)
    for data in (
        b"\x01",
        b"\x09\x5e\xa7\xb3" + b"\x00" * 64,
        b"\x23\xb8\x72\xdd" + b"\x00" * 64,
        b"\xd5\x05\xac\xcf" + b"\x00" * 64,
        ERC20_TRANSFER_SELECTOR + b"\x00" * 31,
    ):
        with pytest.raises(ValidationError):
            encode_exec_transaction(replace_data(ERC20_TX, data), sigs)


def test_exec_rejects_bad_transfer_values() -> None:
    digest = safe_tx_hash(DOMAIN, NATIVE_TX)
    sigs = signatures(digest)
    zero_to = (
        ERC20_TRANSFER_SELECTOR
        + encode(("address", "uint256"), [EvmAddress.zero().value, 1])
    )
    zero_amount = (
        ERC20_TRANSFER_SELECTOR + encode(("address", "uint256"), [PAYOUT.value, 0])
    )
    for data in (zero_to, zero_amount):
        with pytest.raises(ValidationError):
            encode_exec_transaction(replace_data(ERC20_TX, data), sigs)
    with pytest.raises(ValidationError):
        encode_exec_transaction(replace_data(ERC20_TX, ERC20_TX.data, value=1), sigs)


def test_exec_rejects_mutated_safe_tx() -> None:
    digest = safe_tx_hash(DOMAIN, NATIVE_TX)
    sigs = signatures(digest)
    for field, value in (
        ("operation", 1),
        ("safe_tx_gas", 1),
        ("base_gas", 1),
        ("gas_price", 1),
        ("gas_token", PAYOUT),
        ("refund_receiver", PAYOUT),
        ("to", EvmAddress.zero()),
    ):
        tx = replace_data(NATIVE_TX, b"")
        object.__setattr__(tx, field, value)
        with pytest.raises(ValidationError):
            encode_exec_transaction(tx, sigs)
    with pytest.raises(ValidationError):
        encode_exec_transaction(object(), sigs)  # type: ignore[arg-type]


def test_exec_rejects_bad_signatures() -> None:
    digest = safe_tx_hash(DOMAIN, NATIVE_TX)
    sigs = signatures(digest)
    for value in (b"", sigs[:64], sigs + b"\x00", sigs[:-1] + b"\x02"):
        with pytest.raises(SignatureError):
            encode_exec_transaction(NATIVE_TX, value)
    high = bytearray(sigs[:65])
    s = int.from_bytes(high[32:64], "big")
    high[32:64] = (SECP256K1_N - s).to_bytes(32, "big")
    with pytest.raises(SignatureError):
        encode_exec_transaction(NATIVE_TX, bytes(high))
    for value in ("signature", 1, (b"",), (1,)):
        with pytest.raises((SignatureError, ValidationError)):
            encode_exec_transaction(NATIVE_TX, value)  # type: ignore[arg-type]


def test_no_out_of_scope_calldata() -> None:
    from multisig_escrow.evm import calldata as module

    for name in (
        "approve",
        "transfer_from",
        "transferFrom",
        "permit",
        "verify",
        "verify_safe_transfer",
    ):
        assert not hasattr(module, name)
    assert "PrivateKey" not in inspect.getsource(module)


def replace_data(tx: SafeTx, data: bytes, *, value: int | None = None) -> SafeTx:
    from dataclasses import replace

    changes = {"data": data}
    if value is not None:
        changes["value"] = value
    return replace(tx, **changes)


def test_exec_single_approval() -> None:
    digest = safe_tx_hash(DOMAIN, NATIVE_TX)
    approval = SafeApproval(PRIVATE_KEYS[0].sign_msg_hash(digest).to_bytes())
    calldata = encode_exec_transaction(NATIVE_TX, approval)
    fields = decode(EXEC_TYPES, calldata[4:])
    assert len(fields[9]) == 65
    assert fields[9][-1] in (27, 28)


def test_exec_rejects_decode_failure(monkeypatch) -> None:
    from multisig_escrow.evm import calldata as module

    tx = replace_data(ERC20_TX, ERC20_TRANSFER_SELECTOR + b"\x00" * 64)
    sigs = signatures(safe_tx_hash(DOMAIN, NATIVE_TX))

    def broken(*args, **kwargs):
        raise ValueError("decode")

    monkeypatch.setattr(module, "decode", broken)
    with pytest.raises(ValidationError):
        encode_exec_transaction(tx, sigs)
