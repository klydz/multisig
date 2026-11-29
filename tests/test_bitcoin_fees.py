from __future__ import annotations

import inspect
from dataclasses import replace

import pytest

from multisig_escrow.bitcoin import (
    BitcoinFeePolicy,
    BitcoinNetwork,
    BitcoinPolicy,
    BtcPayout,
    BtcUtxo,
    CsvDelay,
    FeeBounds,
    TimelockMaturity,
    TimelockRefund,
    VsizeEstimate,
    build_settlement_psbt,
    combine_psbts,
    dust_rate,
    dust_threshold,
    estimate_vsize,
    fee_bounds,
    finalize_psbt,
    is_dust,
    output_dust,
    validate_fee,
    verify_final_transaction,
    verify_psbt,
    vsize_bounds,
)
from multisig_escrow.bitcoin import fees as fee_module
from multisig_escrow.bitcoin import finalize as finalizer
from multisig_escrow.bitcoin import verify as verifier
from multisig_escrow.core import (
    MAX_BTC_SATS,
    FeePolicy,
    RecoveryPolicy,
    SettlementError,
    SignerId,
    ValidationError,
    VerificationError,
)
from multisig_escrow.fsm import SettlementAction, SettlementPath
from tests.bitcoin_vectors import (
    MAIN_ADDRESS,
    MAIN_NESTED_SCRIPT_PUBKEY,
    MAIN_SCRIPT_PUBKEY,
)
from tests.btc_signer import make_wallet, sign

P2WPKH = bytes.fromhex("0014" + "33" * 20)
P2PKH = bytes.fromhex("76a914" + "44" * 20 + "88ac")
P2TR = bytes.fromhex("5120" + "55" * 32)
OP_RETURN = bytes.fromhex("6a00")


def payout() -> BtcPayout:
    return BtcPayout.from_address(MAIN_ADDRESS, BitcoinNetwork.MAINNET)


def fee_policy(
    minimum: int = 1000,
    maximum: int = 20_000,
    min_rate: int = 1,
    max_rate: int | None = None,
) -> BitcoinFeePolicy:
    return BitcoinFeePolicy(
        min_fee=minimum,
        max_fee=maximum,
        min_fee_rate_sat_vb=min_rate,
        max_fee_rate_sat_vb=max_rate,
    )


def wallet_policy(
    item: BitcoinFeePolicy | None = None,
    wrapped: bool = False,
) -> tuple[object, BitcoinPolicy]:
    wallet = make_wallet(wrapped)
    policy = BitcoinPolicy(
        2,
        wallet.policy.signers,
        BitcoinNetwork.MAINNET,
        wrapped,
        None,
        item,
    )
    return wallet, policy


def utxo(policy: BitcoinPolicy, amount: int = 1_200_000, confirmations: int = 6) -> BtcUtxo:
    return BtcUtxo(b"\x11" * 32, 1, amount, policy.script_pubkey(), confirmations)


def build(
    policy: BitcoinPolicy,
    fee: int = 1500,
    amount: int = 1_000_000,
    total: int = 1_200_000,
    item: BitcoinFeePolicy | None = None,
):
    return build_settlement_psbt(
        policy,
        payout(),
        amount,
        (utxo(policy, total),),
        fee,
        fee_policy=item,
    )


def finalized(plan):
    wallet = make_wallet(plan.policy.wrapped)
    first = sign(plan.psbt_base64, wallet.roots[0])
    second = sign(plan.psbt_base64, wallet.roots[1])
    combined = combine_psbts(plan, (first, second))
    return finalize_psbt(plan, combined), combined


def test_fee_policy_surface() -> None:
    policy = BitcoinFeePolicy(min_fee=1000, max_fee=20_000)
    assert policy.min_fee == 1000
    assert policy.max_fee == 20_000
    assert policy.min_fee_sats == 1000
    assert policy.max_fee_sats == 20_000
    assert policy.min_fee_rate_sat_vb == 1
    assert policy.max_fee_rate_sat_vb is None
    assert policy.to_canonical() == {
        "min_fee": 1000,
        "max_fee": 20_000,
        "max_fee_rate_sat_vb": None,
        "min_fee_rate_sat_vb": 1,
    }
    alias = BitcoinFeePolicy(min_fee_sats=1000, max_fee_sats=20_000)
    assert alias.min_fee == 1000
    assert BitcoinFeePolicy.from_sats(1000, 20_000).max_fee == 20_000
    assert "BitcoinFeePolicy" in repr(policy)


def test_fee_policy_rejects_bad_bounds() -> None:
    with pytest.raises(ValidationError):
        BitcoinFeePolicy(min_fee=2000, max_fee=1000)
    with pytest.raises(ValidationError):
        BitcoinFeePolicy(min_fee=1000, max_fee=2000, min_fee_rate_sat_vb=10, max_fee_rate_sat_vb=5)
    with pytest.raises(ValidationError):
        BitcoinFeePolicy(min_fee=-1, max_fee=2000)
    with pytest.raises(ValidationError):
        BitcoinFeePolicy(min_fee=True, max_fee=2000)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        BitcoinFeePolicy(min_fee=1000, max_fee=MAX_BTC_SATS + 1)
    with pytest.raises(ValidationError):
        BitcoinFeePolicy(min_fee=1000, min_fee_sats=1001, max_fee=2000)
    with pytest.raises(ValidationError):
        BitcoinFeePolicy(max_fee=2000)
    with pytest.raises(ValidationError):
        BitcoinFeePolicy(min_fee=1000)


def test_policy_fee_integration() -> None:
    item = fee_policy()
    wallet, policy = wallet_policy(item)
    assert policy.fee_policy is item
    assert policy.to_canonical()["fee_policy"] == item.to_canonical()
    plan = build(policy)
    assert plan.fee_policy is item
    assert plan.fee == 1500
    with pytest.raises(ValidationError):
        BitcoinPolicy(
            2,
            wallet.policy.signers,
            BitcoinNetwork.MAINNET,
            fee_policy=object(),  # type: ignore[arg-type]
        )
    other = fee_policy(1000, 30_000)
    plan = build(policy, item=other)
    assert plan.fee_policy is other
    core_item = FeePolicy(1000, 30_000)
    plan = build(policy, item=core_item)
    assert plan.fee_policy is core_item


def test_dust_thresholds() -> None:
    assert dust_threshold(bytes.fromhex(MAIN_SCRIPT_PUBKEY)) == 330
    assert dust_threshold(bytes.fromhex(MAIN_NESTED_SCRIPT_PUBKEY)) == 540
    assert dust_threshold(P2WPKH) == 294
    assert dust_threshold(P2PKH) == 546
    assert dust_threshold(P2TR) == 330
    assert dust_threshold(OP_RETURN) == 0
    assert dust_threshold(bytes.fromhex(MAIN_SCRIPT_PUBKEY), 1) == 330
    assert dust_threshold(bytes.fromhex(MAIN_SCRIPT_PUBKEY), 10) == 1100
    assert is_dust(329, bytes.fromhex(MAIN_SCRIPT_PUBKEY)) is True
    assert is_dust(330, bytes.fromhex(MAIN_SCRIPT_PUBKEY)) is False
    assert output_dust(329, bytes.fromhex(MAIN_SCRIPT_PUBKEY), None) is True
    assert output_dust(330, bytes.fromhex(MAIN_SCRIPT_PUBKEY), None) is False
    assert dust_rate(None) == 3
    assert dust_rate(fee_policy(min_rate=10)) == 10
    with pytest.raises(ValidationError):
        dust_threshold(b"")
    with pytest.raises(ValidationError):
        dust_threshold(bytes.fromhex(MAIN_SCRIPT_PUBKEY), -1)
    with pytest.raises(ValidationError):
        is_dust(-1, bytes.fromhex(MAIN_SCRIPT_PUBKEY))


def test_vsize_estimates() -> None:
    _, policy = wallet_policy()
    two = (payout().script_pubkey, policy.script_pubkey())
    assert vsize_bounds(policy, 1, two) == VsizeEstimate(200, 202)
    assert vsize_bounds(policy, 1, 2) == VsizeEstimate(200, 202)
    assert estimate_vsize(policy, 1, two) == 202
    with pytest.raises(ValidationError):
        estimate_vsize(policy, 1, True)
    with pytest.raises(ValidationError):
        estimate_vsize(policy, 1, object())  # type: ignore[arg-type]
    nested, nested_policy = wallet_policy(wrapped=True)
    nested_scripts = (payout().script_pubkey, nested_policy.script_pubkey())
    assert vsize_bounds(nested_policy, 1, nested_scripts) == VsizeEstimate(224, 226)
    assert vsize_bounds(policy, 2, two).maximum > vsize_bounds(policy, 1, two).maximum
    buyer = SignerId("buyer")
    timelock = TimelockRefund(CsvDelay.blocks(144), buyer, RecoveryPolicy(1, (buyer,)))
    locked = BitcoinPolicy(2, policy.signers, BitcoinNetwork.MAINNET, False, timelock)
    locked_scripts = (payout().script_pubkey, locked.script_pubkey())
    timelock_estimate = vsize_bounds(
        locked,
        1,
        locked_scripts,
        SettlementPath.TIMELOCK,
    )
    primary_estimate = vsize_bounds(
        locked,
        1,
        locked_scripts,
        SettlementPath.PRIMARY,
    )
    assert timelock_estimate == VsizeEstimate(193, 194)
    assert primary_estimate == VsizeEstimate(211, 213)
    with pytest.raises(ValidationError):
        vsize_bounds(object(), 1, two)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        vsize_bounds(policy, 0, two)
    with pytest.raises(ValidationError):
        vsize_bounds(policy, 1, ())
    with pytest.raises(ValidationError):
        vsize_bounds(policy, 1, (b"",))
    with pytest.raises(ValidationError):
        vsize_bounds(policy, 1, two, "primary")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        vsize_bounds(policy, 1, two, SettlementPath.TIMELOCK)


def test_fee_bounds_and_validation() -> None:
    estimate = VsizeEstimate(200, 202)
    policy = fee_policy()
    assert fee_bounds(policy, estimate) == FeeBounds(1000, 20_000)
    assert fee_bounds(policy, 200) == FeeBounds(1000, 20_000)
    assert fee_bounds(fee_policy(min_rate=10), estimate) == FeeBounds(2020, 20_000)
    assert fee_bounds(fee_policy(max_rate=5), estimate) == FeeBounds(1000, 1000)
    with pytest.raises(ValidationError):
        fee_bounds(fee_policy(min_rate=10, max_rate=5), estimate)
    with pytest.raises(ValidationError):
        fee_bounds(object(), estimate)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        fee_bounds(policy, object())  # type: ignore[arg-type]
    assert validate_fee(policy, 1500, estimate) == FeeBounds(1000, 20_000)
    assert validate_fee(policy, 1500, 200) == FeeBounds(1000, 20_000)
    with pytest.raises(SettlementError):
        validate_fee(policy, 999, estimate)
    with pytest.raises(SettlementError):
        validate_fee(policy, 20_001, estimate)
    with pytest.raises(SettlementError):
        validate_fee(fee_policy(1000, 1000, min_rate=10), 1500, estimate)
    with pytest.raises(ValidationError):
        validate_fee(policy, -1, estimate)
    with pytest.raises(ValidationError):
        validate_fee(object(), 1500, estimate)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        validate_fee(policy, 1500, object())  # type: ignore[arg-type]


def test_builder_fee_bounds() -> None:
    _, policy = wallet_policy()
    item = fee_policy()
    plan = build(policy, item=item)
    assert plan.fee == 1500
    assert plan.change == 198_500
    assert plan.sequence == 0xFFFFFFFE
    assert plan.fee_rate_sat_vb == 7
    assert "fee 1500" in plan.summary()
    with pytest.raises(SettlementError):
        build(policy, fee=1500, item=fee_policy(2000, 20_000))
    with pytest.raises(SettlementError):
        build(policy, fee=1500, item=fee_policy(1000, 1400))
    with pytest.raises(SettlementError):
        build(policy, fee=1500, item=fee_policy(min_rate=10))
    with pytest.raises(SettlementError):
        build(policy, fee=1500, item=fee_policy(max_rate=5))
    with pytest.raises(ValidationError):
        build(policy, item=object())  # type: ignore[arg-type]


def test_builder_dust_output_and_change() -> None:
    _, policy = wallet_policy()
    item = fee_policy(maximum=250_000)
    with pytest.raises(SettlementError):
        build(policy, amount=100, item=item)

    absorbed = build(policy, fee=199_800, item=item)
    assert absorbed.change == 0
    assert absorbed.fee == 200_000
    assert len(absorbed.tx.vout) == 1
    final, combined = finalized(absorbed)
    assert verify_psbt(combined, absorbed).fee == 200_000
    assert verify_final_transaction(final.raw_tx, absorbed).fee == 200_000

    boundary = build(policy, fee=199_670, item=item)
    assert boundary.change == 330
    assert boundary.fee == 199_670
    assert len(boundary.tx.vout) == 2
    final, _ = finalized(boundary)
    assert verify_final_transaction(final.raw_tx, boundary).fee == 199_670

    with pytest.raises(SettlementError):
        build(policy, fee=199_800, item=fee_policy(maximum=199_999))


def test_verifier_fee_policy() -> None:
    _, policy = wallet_policy()
    item = fee_policy()
    plan = build(policy, item=item)
    final, combined = finalized(plan)
    assert verify_psbt(combined, plan).fee == 1500
    assert verify_final_transaction(final.raw_tx, plan).fee == 1500
    assert final.fee_rate_sat_vb == 1500 // final.vsize

    cases = (
        fee_policy(1600, 20_000),
        fee_policy(1000, 1400),
        fee_policy(min_rate=10),
        fee_policy(max_rate=5),
    )
    for replacement in cases:
        with pytest.raises(VerificationError):
            verify_psbt(combined, replace(plan, fee_policy=replacement))
        with pytest.raises(VerificationError):
            verify_final_transaction(final.raw_tx, replace(plan, fee_policy=replacement))

    with pytest.raises(VerificationError):
        verify_psbt(combined, replace(plan, fee_policy=object()))  # type: ignore[arg-type]
    with pytest.raises(VerificationError):
        verify_final_transaction(final.raw_tx, replace(plan, fee_policy=object()))  # type: ignore[arg-type]

    fallback = replace(plan, fee_policy=None)
    assert verify_psbt(combined, fallback).fee == 1500

    _, policy_item = wallet_policy(item)
    attached = build(policy_item)
    fallback = replace(attached, fee_policy=None)
    assert verify_psbt(combined, fallback).fee == 1500
    with pytest.raises(VerificationError):
        verify_psbt(
            combined,
            replace(
                fallback,
                policy=replace(policy_item, fee_policy=fee_policy(min_rate=10)),
            ),
        )


def test_verifier_dust_outputs() -> None:
    _, policy = wallet_policy()
    plan = build(policy, item=fee_policy())
    final, combined = finalized(plan)
    payout_dust = replace(
        plan,
        amount=100,
        change=plan.change + plan.amount - 100,
    )
    with pytest.raises(VerificationError):
        verify_psbt(combined, payout_dust)
    with pytest.raises(VerificationError):
        verify_final_transaction(final.raw_tx, payout_dust)
    change_dust = replace(
        plan,
        change=100,
        fee=plan.fee + plan.change - 100,
    )
    with pytest.raises(VerificationError):
        verify_psbt(combined, change_dust)
    with pytest.raises(VerificationError):
        verify_final_transaction(final.raw_tx, change_dust)


def test_timelock_fee_policy() -> None:
    wallet = make_wallet()
    buyer = SignerId("buyer")
    timelock = TimelockRefund(CsvDelay.blocks(144), buyer, RecoveryPolicy(1, (buyer,)))
    item = fee_policy(1000, 20_000, min_rate=5, max_rate=10)
    policy = BitcoinPolicy(
        2,
        wallet.policy.signers,
        BitcoinNetwork.MAINNET,
        False,
        timelock,
        item,
    )
    source = BtcUtxo(b"\x11" * 32, 1, 1_200_000, policy.script_pubkey(), 200)
    plan = build_settlement_psbt(
        policy,
        payout(),
        1_000_000,
        (source,),
        1500,
        SettlementAction.REFUND,
        SettlementPath.TIMELOCK,
        TimelockMaturity(144),
    )
    assert plan.path is SettlementPath.TIMELOCK
    assert plan.fee_policy is item
    assert plan.sequence == 144
    assert "timelock" in plan.summary()
    signed = sign(plan.psbt_base64, wallet.roots[0])
    assert verify_psbt(signed, plan).quorum is True
    final = finalize_psbt(plan, signed)
    assert verify_final_transaction(final.raw_tx, plan).fee == 1500
    with pytest.raises(SettlementError):
        build_settlement_psbt(
            policy,
            payout(),
            1_000_000,
            (source,),
            1500,
            SettlementAction.REFUND,
            SettlementPath.TIMELOCK,
            TimelockMaturity(144),
            fee_policy(1000, 20_000, max_rate=7),
        )


def test_verifier_does_not_use_fees_module(monkeypatch) -> None:
    assert "bitcoin.fees" not in inspect.getsource(verifier)
    assert "bitcoin.fees" not in inspect.getsource(finalizer)
    _, policy = wallet_policy()
    plan = build(policy, item=fee_policy())
    final, combined = finalized(plan)

    def disabled(*args, **kwargs):
        raise AssertionError("fee builder called")

    monkeypatch.setattr(fee_module, "estimate_vsize", disabled)
    monkeypatch.setattr(fee_module, "dust_threshold", disabled)
    monkeypatch.setattr(fee_module, "validate_fee", disabled)
    assert verify_psbt(combined, plan).fee == 1500
    assert finalize_psbt(plan, combined).fee == 1500
    assert verify_final_transaction(final.raw_tx, plan).fee == 1500


def test_fee_helper_branches() -> None:
    from multisig_escrow.bitcoin.fees import (
        _push_size,
        _varint_size,
        _witness_program,
    )

    assert _varint_size(0) == 1
    assert _varint_size(0xFC) == 1
    assert _varint_size(0xFD) == 3
    assert _varint_size(0xFFFF) == 3
    assert _varint_size(0x10000) == 5
    assert _varint_size(0x100000000) == 9
    assert _push_size(0) == 1
    assert _push_size(0x4B) == 76
    assert _push_size(0x4C) == 78
    assert _push_size(0xFF) == 257
    assert _push_size(0x100) == 259
    assert _push_size(0x10000) == 65541
    assert _witness_program(bytes.fromhex(MAIN_SCRIPT_PUBKEY)) is True
    assert _witness_program(P2WPKH) is True
    assert _witness_program(P2TR) is True
    assert _witness_program(b"\x00\x14") is False
    assert _witness_program(b"\x00\x20" + b"\x00" * 41) is False
    assert _witness_program(b"\x76\xa9\x14" + b"\x00" * 20 + b"\x88\xac") is False
    with pytest.raises(ValidationError):
        VsizeEstimate(2, 1)
    with pytest.raises(ValidationError):
        FeeBounds(2, 1)
    with pytest.raises(ValidationError):
        BitcoinFeePolicy(min_fee=1000, max_fee=2000, max_fee_sats=3000)
    assert dust_threshold(b"\x00\x14") > 0
    assert dust_threshold(b"\x00\x20" + b"\x00" * 41) > 0


def test_verifier_fee_helper_branches() -> None:
    from multisig_escrow.bitcoin.verify import (
        _check_fee_policy,
        _dust_rate,
        _dust_threshold,
        _push_size,
        _varint_size,
        _witness_program,
    )

    assert _varint_size(0xFC) == 1
    assert _varint_size(0xFD) == 3
    assert _varint_size(0x10000) == 5
    assert _varint_size(0x100000000) == 9
    assert _push_size(0x4B) == 76
    assert _push_size(0x4C) == 78
    assert _push_size(0x100) == 259
    assert _push_size(0x10000) == 65541
    assert _witness_program(bytes.fromhex(MAIN_SCRIPT_PUBKEY)) is True
    assert _witness_program(b"\x00\x14") is False
    assert _witness_program(b"\x00\x20" + b"\x00" * 41) is False
    assert _witness_program(P2PKH) is False
    assert _dust_rate(None) == 3
    assert _dust_threshold(OP_RETURN, 3) == 0
    with pytest.raises(VerificationError):
        _dust_threshold(b"", 3)
    policy = fee_policy()
    object.__setattr__(policy, "min_fee_rate_sat_vb", -1)
    with pytest.raises(VerificationError):
        _dust_rate(policy)
    _, wallet_policy_item = wallet_policy(fee_policy())
    plan = build(wallet_policy_item, item=fee_policy())
    with pytest.raises(VerificationError):
        _check_fee_policy(
            replace(
                plan,
                fee_policy=fee_policy(1000, 1000, min_rate=10),
            ),
            1500,
            200,
            202,
        )
