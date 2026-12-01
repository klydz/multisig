from __future__ import annotations

import inspect
from dataclasses import dataclass, replace

import pytest
from eth_abi.abi import decode, encode
from eth_keys import keys
from eth_utils.crypto import keccak

from multisig_escrow.core import VerificationError
from multisig_escrow.core.errors import ValidationError
from multisig_escrow.evm import (
    Eip712Domain,
    Erc20Asset,
    EvmAddress,
    NativeAsset,
    SafeAccount,
    SafeApproval,
    SafeTransferPlan,
    SafeTx,
    SafeVersion,
    approval_bytes,
    encode_erc20_transfer,
    encode_exec_transaction,
    safe_tx_hash,
    verify_safe_digest,
    verify_safe_transfer,
)
from multisig_escrow.evm import verify as verifier

PRIVATE_KEYS = tuple(keys.PrivateKey(bytes([seed]) * 32) for seed in (1, 2, 3, 4))
OWNERS = tuple(
    EvmAddress.parse(key.public_key.to_checksum_address()) for key in PRIVATE_KEYS[:3]
)
OUTSIDER = EvmAddress.parse(PRIVATE_KEYS[3].public_key.to_checksum_address())
SAFE_ADDRESS = EvmAddress.parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
PAYOUT = EvmAddress.parse("0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359")
TOKEN = EvmAddress.parse("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
ZERO = EvmAddress.zero()
AMOUNT = 10**18
ERC20_AMOUNT = 123_456
EXEC_SELECTOR = bytes.fromhex("6a761202")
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
NATIVE_DIGEST = "022b9c6c349208bbdf21036de9748e791fbcd56f37b435df72fc96957aa8ce8f"
NATIVE_CALL_HASH = "db91d699fe63a981e51ee231a56946044223f9ae6fa1e9099f9b3ae4e90d5ccd"
ERC20_DIGEST = "132894b5a9c6ddc2d5ac9513c9addb02f835b78a9f63b4296f34c4e142671f75"
ERC20_CALL_HASH = "cf0f06c597fed3f52632d561aa95def2b982d2a57f0e0d9d068c05551ba29411"
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


@dataclass(frozen=True)
class Setup:
    plan: SafeTransferPlan
    digest: bytes
    calldata: bytes
    signatures: bytes
    approvals: tuple[SafeApproval, ...]


def fresh_safe(version: SafeVersion = SafeVersion.V1_4_1) -> SafeAccount:
    return SafeAccount(SAFE_ADDRESS, 1, OWNERS, 2, version)


def native_setup(version: SafeVersion = SafeVersion.V1_4_1) -> Setup:
    safe = fresh_safe(version)
    tx = SafeTx(PAYOUT, AMOUNT, b"", nonce=7)
    plan = SafeTransferPlan(safe, NativeAsset(1), PAYOUT, AMOUNT, 7, tx)
    digest = safe_tx_hash(Eip712Domain.from_safe(safe), tx)
    raw = tuple(
        PRIVATE_KEYS[index].sign_msg_hash(digest).to_bytes() for index in (1, 0)
    )
    signatures = approval_bytes(safe, digest, raw)
    calldata = encode_exec_transaction(tx, signatures)
    return Setup(plan, digest, calldata, signatures, tuple(SafeApproval(item) for item in raw))


def erc20_setup(version: SafeVersion = SafeVersion.V1_4_1) -> Setup:
    safe = fresh_safe(version)
    data = encode_erc20_transfer(PAYOUT, ERC20_AMOUNT)
    tx = SafeTx(TOKEN, 0, data, nonce=8)
    plan = SafeTransferPlan(
        safe,
        Erc20Asset(1, TOKEN, "USDC", 6),
        PAYOUT,
        ERC20_AMOUNT,
        8,
        tx,
    )
    digest = safe_tx_hash(Eip712Domain.from_safe(safe), tx)
    raw = tuple(
        PRIVATE_KEYS[index].sign_msg_hash(digest).to_bytes() for index in (1, 0)
    )
    signatures = approval_bytes(safe, digest, raw)
    calldata = encode_exec_transaction(tx, signatures)
    return Setup(plan, digest, calldata, signatures, tuple(SafeApproval(item) for item in raw))


def raw_exec(
    *,
    to: EvmAddress,
    value: int,
    data: bytes,
    signatures: bytes,
    operation: int = 0,
    safe_tx_gas: int = 0,
    base_gas: int = 0,
    gas_price: int = 0,
    gas_token: EvmAddress = ZERO,
    refund_receiver: EvmAddress = ZERO,
) -> bytes:
    return EXEC_SELECTOR + encode(
        EXEC_TYPES,
        [
            to.value,
            value,
            data,
            operation,
            safe_tx_gas,
            base_gas,
            gas_price,
            gas_token.value,
            refund_receiver.value,
            signatures,
        ],
    )


def expect_fail(plan: SafeTransferPlan, calldata: bytes, approvals=None) -> None:
    with pytest.raises(VerificationError):
        verify_safe_transfer(plan, calldata, approvals)


def split(signatures: bytes) -> tuple[bytes, ...]:
    return tuple(
        signatures[offset : offset + 65] for offset in range(0, len(signatures), 65)
    )


def high_s(signature: bytes) -> bytes:
    s = int.from_bytes(signature[32:64], "big")
    return signature[:32] + (SECP256K1_N - s).to_bytes(32, "big") + signature[64:]


def owner_of(index: int) -> EvmAddress:
    return EvmAddress.parse(PRIVATE_KEYS[index].public_key.to_checksum_address())


def signature_for(index: int, digest: bytes) -> bytes:
    return PRIVATE_KEYS[index].sign_msg_hash(digest).to_bytes()


def ordered_blob(indices: tuple[int, ...], digest: bytes) -> bytes:
    return b"".join(
        signature
        for _, signature in sorted(
            ((owner_of(index), signature_for(index, digest)) for index in indices),
            key=lambda pair: pair[0].to_bytes(),
        )
    )


def test_native_known_vector() -> None:
    setup = native_setup()
    assert setup.digest.hex() == NATIVE_DIGEST
    assert setup.plan.signing_hash == setup.digest
    assert keccak(setup.calldata).hex() == NATIVE_CALL_HASH
    result = verify_safe_transfer(setup.plan, setup.calldata, setup.approvals)
    assert result.safe_tx_hash == setup.digest
    assert result.owners == (OWNERS[0], OWNERS[1])
    assert result.threshold == 2
    assert result.operation == 0
    assert result.to == PAYOUT
    assert result.value == AMOUNT
    assert result.data == b""
    assert result.nonce == 7
    assert result.warnings == ()
    verify_safe_digest(setup.plan, setup.digest)


def test_erc20_known_vector() -> None:
    setup = erc20_setup()
    assert setup.digest.hex() == ERC20_DIGEST
    assert setup.plan.signing_hash == setup.digest
    assert keccak(setup.calldata).hex() == ERC20_CALL_HASH
    result = verify_safe_transfer(setup.plan, setup.calldata, setup.approvals)
    assert result.safe_tx_hash == setup.digest
    assert result.owners == (OWNERS[0], OWNERS[1])
    assert result.to == TOKEN
    assert result.value == 0
    assert result.data == setup.plan.safe_tx.data
    assert result.nonce == 8


def test_safe_versions() -> None:
    for version in (SafeVersion.V1_3_0, SafeVersion.V1_4_1):
        setup = native_setup(version)
        assert verify_safe_transfer(setup.plan, setup.calldata).safe_tx_hash == setup.digest
        assert verify_safe_transfer(
            setup.plan,
            setup.calldata,
            setup.approvals,
        ).owners == (OWNERS[0], OWNERS[1])


def test_approval_modes() -> None:
    setup = native_setup()
    assert verify_safe_transfer(setup.plan, setup.calldata).owners
    assert verify_safe_transfer(setup.plan, setup.calldata, ()).owners
    assert verify_safe_transfer(setup.plan, setup.calldata, None).owners
    assert verify_safe_transfer(setup.plan, setup.calldata, setup.signatures).owners
    assert verify_safe_transfer(
        setup.plan,
        setup.calldata,
        setup.approvals,
    ).owners
    three = tuple(
        SafeApproval(signature_for(index, setup.digest)) for index in (2, 0, 1)
    )
    calldata = raw_exec(
        to=PAYOUT,
        value=AMOUNT,
        data=b"",
        signatures=ordered_blob((2, 0, 1), setup.digest),
    )
    assert verify_safe_transfer(
        setup.plan,
        calldata,
        three,
    ).owners == tuple(sorted(OWNERS, key=lambda owner: owner.to_bytes()))


def test_calldata_field_mutations() -> None:
    setup = native_setup()
    sigs = setup.signatures
    cases = (
        raw_exec(to=OUTSIDER, value=AMOUNT, data=b"", signatures=sigs),
        raw_exec(to=PAYOUT, value=AMOUNT + 1, data=b"", signatures=sigs),
        raw_exec(to=PAYOUT, value=AMOUNT, data=b"\x01", signatures=sigs),
        raw_exec(to=PAYOUT, value=AMOUNT, data=b"", signatures=sigs, operation=1),
        raw_exec(to=PAYOUT, value=AMOUNT, data=b"", signatures=sigs, safe_tx_gas=1),
        raw_exec(to=PAYOUT, value=AMOUNT, data=b"", signatures=sigs, base_gas=1),
        raw_exec(to=PAYOUT, value=AMOUNT, data=b"", signatures=sigs, gas_price=1),
        raw_exec(to=PAYOUT, value=AMOUNT, data=b"", signatures=sigs, gas_token=OUTSIDER),
        raw_exec(
            to=PAYOUT,
            value=AMOUNT,
            data=b"",
            signatures=sigs,
            refund_receiver=OUTSIDER,
        ),
    )
    for calldata in cases:
        expect_fail(setup.plan, calldata, setup.approvals)
    for calldata in (
        b"\x00" + setup.calldata[1:],
        setup.calldata + b"\x00",
        setup.calldata[:-1],
        b"",
        b"\x6a\x76\x12",
    ):
        expect_fail(setup.plan, calldata, setup.approvals)


def test_signature_mutations() -> None:
    setup = native_setup()
    first, second = split(setup.signatures)
    cases = {
        "high s": high_s(first) + second,
        "v 29": first[:64] + b"\x1d" + second,
        "v 31": first[:64] + b"\x1f" + second,
        "v 32": first[:64] + b"\x20" + second,
        "order": second + first,
        "duplicate": first + first,
        "threshold": first,
    }
    for signatures in cases.values():
        calldata = raw_exec(
            to=PAYOUT,
            value=AMOUNT,
            data=b"",
            signatures=signatures,
        )
        expect_fail(setup.plan, calldata, setup.approvals)
    wrong = ordered_blob((3, 0), setup.digest)
    calldata = raw_exec(to=PAYOUT, value=AMOUNT, data=b"", signatures=wrong)
    expect_fail(setup.plan, calldata, setup.approvals)


def test_wrong_digest_signatures() -> None:
    setup = native_setup()
    other = keccak(b"other")
    sigs = ordered_blob((0, 1), other)
    calldata = raw_exec(to=PAYOUT, value=AMOUNT, data=b"", signatures=sigs)
    expect_fail(setup.plan, calldata, setup.approvals)


def test_approval_mutations() -> None:
    setup = native_setup()
    first, second = split(setup.signatures)
    expect_fail(setup.plan, setup.calldata, (SafeApproval(first),))
    expect_fail(
        setup.plan,
        setup.calldata,
        (SafeApproval(first), SafeApproval(first)),
    )
    unknown = SafeApproval(PRIVATE_KEYS[3].sign_msg_hash(setup.digest).to_bytes())
    expect_fail(setup.plan, setup.calldata, (unknown, SafeApproval(second)))
    expect_fail(setup.plan, setup.calldata, (high_s(first), SafeApproval(second)))
    third = SafeApproval(PRIVATE_KEYS[2].sign_msg_hash(setup.digest).to_bytes())
    expect_fail(setup.plan, setup.calldata, (third, SafeApproval(second)))
    assert verify_safe_transfer(
        setup.plan,
        setup.calldata,
        (SafeApproval(second), SafeApproval(first)),
    ).owners == (OWNERS[0], OWNERS[1])


def test_erc20_calldata_mutations() -> None:
    setup = erc20_setup()
    sigs = setup.signatures
    recipient = encode_erc20_transfer(OUTSIDER, ERC20_AMOUNT)
    amount = encode_erc20_transfer(PAYOUT, ERC20_AMOUNT + 1)
    approve = b"\x09\x5e\xa7\xb3" + b"\x00" * 64
    transfer_from = b"\x23\xb8\x72\xdd" + b"\x00" * 64
    permit = b"\xd5\x05\xac\xcf" + b"\x00" * 64
    cases = (
        raw_exec(to=TOKEN, value=0, data=approve, signatures=sigs),
        raw_exec(to=TOKEN, value=0, data=transfer_from, signatures=sigs),
        raw_exec(to=TOKEN, value=0, data=permit, signatures=sigs),
        raw_exec(to=TOKEN, value=0, data=recipient, signatures=sigs),
        raw_exec(to=TOKEN, value=0, data=amount, signatures=sigs),
        raw_exec(to=OUTSIDER, value=0, data=setup.plan.safe_tx.data, signatures=sigs),
        raw_exec(to=TOKEN, value=1, data=setup.plan.safe_tx.data, signatures=sigs),
        raw_exec(to=TOKEN, value=0, data=b"", signatures=sigs),
    )
    for calldata in cases:
        expect_fail(setup.plan, calldata, setup.approvals)


def test_plan_mutations() -> None:
    setup = native_setup()
    plan = setup.plan
    expect_fail(replace(plan, nonce=9), setup.calldata, setup.approvals)
    expect_fail(replace(plan, to=OUTSIDER), setup.calldata, setup.approvals)
    expect_fail(replace(plan, amount=AMOUNT + 1), setup.calldata, setup.approvals)
    expect_fail(
        replace(plan, safe_tx=replace(plan.safe_tx, nonce=9)),
        setup.calldata,
        setup.approvals,
    )
    expect_fail(
        replace(plan, nonce=9, safe_tx=replace(plan.safe_tx, nonce=9)),
        setup.calldata,
        setup.approvals,
    )
    expect_fail(
        replace(plan, safe_tx=replace(plan.safe_tx, data=b"\x01")),
        setup.calldata,
        setup.approvals,
    )
    expect_fail(
        replace(plan, asset=Erc20Asset(1, TOKEN, "USDC", 6)),
        setup.calldata,
        setup.approvals,
    )

    tx = replace(plan.safe_tx)
    object.__setattr__(tx, "operation", 1)
    expect_fail(replace(plan, safe_tx=tx), setup.calldata, setup.approvals)
    for field in ("safe_tx_gas", "base_gas", "gas_price"):
        tx = replace(plan.safe_tx)
        object.__setattr__(tx, field, 1)
        expect_fail(replace(plan, safe_tx=tx), setup.calldata, setup.approvals)
    for field, value in (
        ("gas_token", PAYOUT),
        ("refund_receiver", PAYOUT),
        ("to", ZERO),
        ("value", AMOUNT + 1),
    ):
        tx = replace(plan.safe_tx)
        object.__setattr__(tx, field, value)
        expect_fail(replace(plan, safe_tx=tx), setup.calldata, setup.approvals)


def test_safe_and_asset_mutations() -> None:
    setup = native_setup()
    safe = setup.plan.safe
    object.__setattr__(safe, "chain_id", 0)
    expect_fail(setup.plan, setup.calldata, setup.approvals)

    setup = native_setup()
    safe = setup.plan.safe
    object.__setattr__(safe, "owners", (OWNERS[0], OWNERS[0]))
    expect_fail(setup.plan, setup.calldata, setup.approvals)

    setup = native_setup()
    safe = setup.plan.safe
    object.__setattr__(safe, "owners", (OWNERS[0], ZERO))
    expect_fail(setup.plan, setup.calldata, setup.approvals)

    setup = native_setup()
    safe = setup.plan.safe
    object.__setattr__(safe, "threshold", 1)
    expect_fail(setup.plan, setup.calldata, setup.approvals)

    setup = native_setup()
    safe = setup.plan.safe
    object.__setattr__(safe, "version", "1.4.1")
    expect_fail(setup.plan, setup.calldata, setup.approvals)

    setup = native_setup()
    object.__setattr__(setup.plan.safe, "address", ZERO)
    expect_fail(setup.plan, setup.calldata, setup.approvals)

    setup = native_setup()
    object.__setattr__(setup.plan.safe, "chain_id", 2)
    expect_fail(setup.plan, setup.calldata, setup.approvals)

    setup = native_setup()
    object.__setattr__(setup.plan.safe, "address", OUTSIDER)
    expect_fail(setup.plan, setup.calldata, setup.approvals)

    setup = erc20_setup()
    object.__setattr__(setup.plan.asset, "address", ZERO)
    expect_fail(setup.plan, setup.calldata, setup.approvals)

    setup = native_setup()
    object.__setattr__(setup.plan.asset, "chain_id", 2)
    expect_fail(setup.plan, setup.calldata, setup.approvals)


def test_digest_verification() -> None:
    setup = native_setup()
    verify_safe_digest(setup.plan, setup.digest)
    for digest in (b"", b"\x00" * 31, b"\x00" * 33, b"\x00" * 32, "digest"):
        with pytest.raises(VerificationError):
            verify_safe_digest(setup.plan, digest)
    with pytest.raises(VerificationError):
        verify_safe_digest(replace(setup.plan, nonce=9), setup.digest)
    with pytest.raises(VerificationError):
        verify_safe_digest(replace(setup.plan, to=OUTSIDER), setup.digest)
    with pytest.raises(VerificationError):
        verify_safe_digest(object(), setup.digest)  # type: ignore[arg-type]
    with pytest.raises(VerificationError):
        verify_safe_transfer(object(), setup.calldata)  # type: ignore[arg-type]


def test_verifier_independence(monkeypatch) -> None:
    setup = native_setup()
    source = inspect.getsource(verifier)
    assert "from .calldata" not in source
    assert "from .eip712" not in source
    assert "from .signatures" not in source
    assert not hasattr(verifier, "safe_tx_hash")
    assert not hasattr(verifier, "encode_exec_transaction")
    assert not hasattr(verifier, "recover_owner")

    from multisig_escrow.evm import calldata as calldata_module
    from multisig_escrow.evm import eip712 as eip712_module
    from multisig_escrow.evm import signatures as signatures_module

    def broken(*args, **kwargs):
        raise AssertionError("builder called")

    monkeypatch.setattr(eip712_module, "safe_tx_hash", broken)
    monkeypatch.setattr(eip712_module, "domain_separator", broken)
    monkeypatch.setattr(eip712_module, "safe_tx_struct_hash", broken)
    monkeypatch.setattr(calldata_module, "encode_exec_transaction", broken)
    monkeypatch.setattr(calldata_module, "encode_erc20_transfer", broken)
    monkeypatch.setattr(signatures_module, "recover_owner", broken)
    monkeypatch.setattr(signatures_module, "validate_approvals", broken)
    monkeypatch.setattr(SafeAccount, "validate", broken)
    monkeypatch.setattr(SafeTx, "__post_init__", broken)

    result = verify_safe_transfer(setup.plan, setup.calldata, setup.approvals)
    assert result.safe_tx_hash == setup.digest
    verify_safe_digest(setup.plan, setup.digest)


def test_plan_type_and_address_edges() -> None:
    setup = native_setup()
    plan = setup.plan
    with pytest.raises(ValidationError):
        replace(plan, to="recipient")  # type: ignore[arg-type]
    broken = EvmAddress.parse(PAYOUT.value)
    object.__setattr__(broken, "value", "bad")
    expect_fail(replace(plan, to=broken), setup.calldata, setup.approvals)
    with pytest.raises(ValidationError):
        replace(plan, safe=object())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        replace(plan, asset=object())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        replace(plan, safe_tx=object())  # type: ignore[arg-type]

    safe = setup.plan.safe
    object.__setattr__(safe, "owners", "owners")
    expect_fail(plan, setup.calldata, setup.approvals)

    setup = native_setup()
    object.__setattr__(setup.plan.safe, "owners", (OWNERS[0],))
    expect_fail(setup.plan, setup.calldata, setup.approvals)


def test_erc20_plan_edges() -> None:
    setup = erc20_setup()
    plan = setup.plan
    other_chain = replace(plan.asset, chain_id=2)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        replace(plan, asset=other_chain)
    zero_token = Erc20Asset(1, TOKEN, "USDC", 6)
    object.__setattr__(zero_token, "address", ZERO)
    expect_fail(replace(plan, asset=zero_token), setup.calldata, setup.approvals)

    cases = (
        b"\x09\x5e\xa7\xb3" + b"\x00" * 64,
        b"\xa9\x05\x9c\xbb" + b"\xff" * 64,
        b"\xa9\x05\x9c\xbb"
        + encode(("address", "uint256"), [ZERO.value, ERC20_AMOUNT]),
        b"\xa9\x05\x9c\xbb"
        + encode(("address", "uint256"), [PAYOUT.value, ERC20_AMOUNT + 1]),
        b"\xa9\x05\x9c\xbb"
        + encode(("address", "uint256"), [PAYOUT.value, 0]),
    )
    for data in cases:
        tx = replace(plan.safe_tx, data=data)
        expect_fail(replace(plan, safe_tx=tx), setup.calldata, setup.approvals)


def test_decode_exec_defensive_paths(monkeypatch) -> None:
    setup = native_setup()
    expect_fail(
        setup.plan,
        raw_exec(to=PAYOUT, value=AMOUNT, data=b"", signatures=b""),
        setup.approvals,
    )
    expect_fail(
        setup.plan,
        raw_exec(to=PAYOUT, value=AMOUNT, data=b"", signatures=b"\x00" * 64),
        setup.approvals,
    )

    monkeypatch.setattr(verifier, "decode", lambda *args, **kwargs: ())
    with pytest.raises(VerificationError):
        verify_safe_transfer(setup.plan, setup.calldata, setup.approvals)
    monkeypatch.undo()

    def broken_encode(*args, **kwargs):
        raise ValueError("encode")

    monkeypatch.setattr(verifier, "encode", broken_encode)
    with pytest.raises(VerificationError):
        verify_safe_transfer(setup.plan, setup.calldata, setup.approvals)
    monkeypatch.undo()

    values = list(decode(EXEC_TYPES, setup.calldata[4:]))
    values[0] = "bad"
    monkeypatch.setattr(verifier, "decode", lambda *args, **kwargs: tuple(values))
    monkeypatch.setattr(
        verifier,
        "encode",
        lambda types, vals: setup.calldata[4:],
    )
    with pytest.raises(VerificationError):
        verify_safe_transfer(setup.plan, setup.calldata, setup.approvals)


def test_signature_parse_defensive_paths(monkeypatch) -> None:
    from multisig_escrow.evm import verify as module

    for raw in (b"", b"\x00" * 64, b"\x00" * 66):
        with pytest.raises(VerificationError):
            module._signature_parts(raw)
    valid = PRIVATE_KEYS[0].sign_msg_hash(keccak(b"x")).to_bytes()
    for r, s in (
        (0, int.from_bytes(valid[32:64], "big")),
        (SECP256K1_N, int.from_bytes(valid[32:64], "big")),
        (int.from_bytes(valid[:32], "big"), 0),
        (int.from_bytes(valid[:32], "big"), SECP256K1_N),
    ):
        candidate = r.to_bytes(32, "big") + s.to_bytes(32, "big") + valid[64:]
        with pytest.raises(VerificationError):
            module._signature_parts(candidate)

    def broken(*args, **kwargs):
        raise RuntimeError("recovery")

    monkeypatch.setattr(module, "EthSignature", broken)
    setup = native_setup()
    with pytest.raises(VerificationError):
        verify_safe_transfer(setup.plan, setup.calldata, setup.approvals)


def test_approval_input_edges() -> None:
    setup = native_setup()
    for approvals in ("approvals", bytearray(b"x"), 1):
        expect_fail(setup.plan, setup.calldata, approvals)
    expect_fail(setup.plan, setup.calldata, (1,))
    expect_fail(setup.plan, setup.calldata, setup.approvals[0])
    assert verify_safe_transfer(
        setup.plan,
        setup.calldata,
        b"".join(signature.signature for signature in setup.approvals),
    ).owners
    assert verify_safe_transfer(
        setup.plan,
        setup.calldata,
        b"",
    ).owners
