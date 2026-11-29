from __future__ import annotations

import inspect
from dataclasses import replace

import pytest

from multisig_escrow.bitcoin import (
    BitcoinFundingTarget,
    BitcoinNetwork,
    BitcoinPolicy,
    BtcPayout,
    BtcSigner,
    BtcUtxo,
    CsvDelay,
    CsvUnit,
    TimelockMaturity,
    TimelockRefund,
    build_settlement_psbt,
    build_timelock_script,
    combine_psbts,
    finalize_psbt,
    validate_maturity,
    verify_final_transaction,
    verify_psbt,
)
from multisig_escrow.bitcoin import finalize as finalizer
from multisig_escrow.bitcoin import timelock as timelock_module
from multisig_escrow.bitcoin import verify as verifier
from multisig_escrow.bitcoin.verify import (
    _check_path,
    _push_bytes,
    _push_int,
    _timelock_key,
    _timelock_policy,
    _timelock_sequence,
)
from multisig_escrow.core import (
    PolicyError,
    RecoveryPolicy,
    SignatureError,
    SignerId,
    TimelockError,
    ValidationError,
    VerificationError,
)
from multisig_escrow.fsm import SettlementAction, SettlementPath
from tests.bitcoin_vectors import MAIN_ADDRESS
from tests.btc_signer import make_wallet, sign
from tests.fakes import make_terms

try:
    from embit.psbt import PSBT
    from embit.script import Script, Witness
    from embit.transaction import Transaction
except ImportError:
    PSBT = None

TIMELOCK_WITNESS = (
    "635221020cbfd8fec17e1e6033bedcb124333805f70ea4179129ccbfea7f1a3ebd50ed86"
    "21025ffa13f12a5b259d19f89da22d6109f3dc2bf63cc5d4e2873dde0e3593a196"
    "20210325e6e4bcc31905f66a4006205f2b7caff683785206bbfae0ee373e52b8168b4f"
    "53ae67029000b27521020cbfd8fec17e1e6033bedcb124333805f70ea4179129ccbfea7f"
    "1a3ebd50ed86ac68"
)
TIMELOCK_ADDRESS = "bc1q5t7ehgt3ath4xktuaa9cwtgavd75g4vhgfnwpwam3vtslck85c7sq6juzc"
TIMELOCK_SCRIPT_PUBKEY = "0020a2fd9ba171eaef53597cef4b872d1d637d4455974266e0bbbb8b170fe2c7a63d"
TIMELOCK_NESTED_ADDRESS = "3DzPySnCeabPDdTLQzruWoXVtSJU37cJHr"
TIMELOCK_REDEEM = "0020a2fd9ba171eaef53597cef4b872d1d637d4455974266e0bbbb8b170fe2c7a63d"


def payout() -> BtcPayout:
    return BtcPayout.from_address(MAIN_ADDRESS, BitcoinNetwork.MAINNET)


def timelock_refund(delay: int = 144, signer: str = "buyer") -> TimelockRefund:
    signer_id = SignerId(signer)
    return TimelockRefund(
        CsvDelay.blocks(delay),
        signer_id,
        RecoveryPolicy(1, (signer_id,)),
    )


def policy_with_timelock(
    wrapped: bool = False,
    delay: int = 144,
    signer: str = "buyer",
) -> tuple[object, BitcoinPolicy]:
    wallet = make_wallet(wrapped)
    policy = BitcoinPolicy(
        2,
        wallet.policy.signers,
        BitcoinNetwork.MAINNET,
        wrapped,
        timelock_refund(delay, signer),
    )
    return wallet, policy


def escrow_utxo(
    policy: BitcoinPolicy,
    confirmations: int = 200,
    amount: int = 1_200_000,
) -> BtcUtxo:
    return BtcUtxo(b"\x11" * 32, 1, amount, policy.script_pubkey(), confirmations)


def build_timelock(
    wrapped: bool = False,
    delay: int = 144,
    maturity: int = 144,
    confirmations: int = 200,
) -> tuple[object, BitcoinPolicy, BtcUtxo, object]:
    wallet, policy = policy_with_timelock(wrapped, delay)
    utxo = escrow_utxo(policy, confirmations)
    plan = build_settlement_psbt(
        policy,
        payout(),
        1_000_000,
        (utxo,),
        1500,
        SettlementAction.REFUND,
        SettlementPath.TIMELOCK,
        TimelockMaturity(maturity),
    )
    return wallet, policy, utxo, plan


def signed_timelock(wrapped: bool = False):
    wallet, policy, utxo, plan = build_timelock(wrapped)
    signed = sign(plan.psbt_base64, wallet.roots[0])
    return wallet, policy, utxo, plan, signed


def expect_verify(plan, psbt) -> None:
    with pytest.raises((VerificationError, SignatureError, TimelockError)):
        verify_psbt(psbt.to_base64(), plan)


def test_csv_delay_encoding() -> None:
    assert CsvDelay.blocks(1).sequence() == 1
    assert CsvDelay.blocks(144).sequence() == 144
    assert CsvDelay.blocks(65535).sequence() == 65535
    assert CsvDelay.blocks(144).to_canonical() == {"value": 144, "unit": "blocks"}
    assert CsvUnit.BLOCKS.value == "blocks"
    for value in (0, 65536, -1):
        with pytest.raises(ValidationError):
            CsvDelay.blocks(value)
    with pytest.raises(ValidationError):
        CsvDelay(1, "seconds")  # type: ignore[arg-type]


def test_timelock_script_vector() -> None:
    _, policy = policy_with_timelock()
    assert policy.witness_script().hex() == TIMELOCK_WITNESS
    assert policy.address() == TIMELOCK_ADDRESS
    assert policy.script_pubkey().hex() == TIMELOCK_SCRIPT_PUBKEY
    assert policy.redeem_script() is None
    assert policy.descriptor() is None
    assert policy.descriptor_body() is None
    assert policy.descriptor_checksum() is None
    assert policy.summary().endswith(TIMELOCK_ADDRESS)

    _, nested = policy_with_timelock(True)
    assert nested.address() == TIMELOCK_NESTED_ADDRESS
    assert nested.redeem_script().hex() == TIMELOCK_REDEEM
    assert nested.script_pubkey().startswith(b"\xa9\x14")
    assert nested.descriptor() is None


def test_timelock_script_direct() -> None:
    key_a = b"\x02" + b"\x01" * 32
    key_b = b"\x03" + b"\x02" * 32
    refund = b"\x02" + b"\x03" * 32
    raw = build_timelock_script(2, (key_b, key_a), 144, refund)
    assert raw.startswith(b"\x63\x52")
    assert b"\x67\x02\x90\x00\xb2\x75" in raw
    assert raw.endswith(b"\x21" + refund + b"\xac\x68")
    one = build_timelock_script(2, (key_a, key_b), 1, refund)
    assert b"\x67\x51\xb2\x75" in one
    high = build_timelock_script(2, (key_a, key_b), 65535, refund)
    assert b"\x67\x03\xff\xff\x00\xb2\x75" in high

    for threshold in (1, 16):
        with pytest.raises(ValidationError):
            build_timelock_script(threshold, (key_a, key_b), 144, refund)
    for keys in ((key_a,), (key_a, key_a), (b"\x01" * 33, key_b), ("key", key_b)):
        with pytest.raises(ValidationError):
            build_timelock_script(2, keys, 144, refund)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        build_timelock_script(2, (key_a, key_b), 144, b"\x01" * 33)
    with pytest.raises(ValidationError):
        build_timelock_script(2, (key_a, key_b), 144, "refund")  # type: ignore[arg-type]
    for sequence in (0, 65536):
        with pytest.raises(ValidationError):
            build_timelock_script(2, (key_a, key_b), sequence, refund)


def test_timelock_refund_validation() -> None:
    buyer = SignerId("buyer")
    good = timelock_refund()
    assert good.sequence() == 144
    assert good.recovery_policy is good.refund_policy
    assert good.to_canonical()["refund_signer_id"] == "buyer"
    for delay in (object(),):
        with pytest.raises(ValidationError):
            TimelockRefund(delay, buyer, RecoveryPolicy(1, (buyer,)))  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        TimelockRefund(CsvDelay.blocks(1), "buyer", RecoveryPolicy(1, (buyer,)))  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        TimelockRefund(CsvDelay.blocks(1), buyer, object())  # type: ignore[arg-type]
    with pytest.raises(PolicyError):
        TimelockRefund(
            CsvDelay.blocks(1),
            buyer,
            RecoveryPolicy(2, (buyer, SignerId("seller"))),
        )
    with pytest.raises(PolicyError):
        TimelockRefund(
            CsvDelay.blocks(1),
            buyer,
            RecoveryPolicy(1, (SignerId("seller"),)),
        )


def test_maturity_rules() -> None:
    timelock = timelock_refund()
    assert validate_maturity(timelock, TimelockMaturity(144), (144,)) == TimelockMaturity(144)
    assert TimelockMaturity(144).to_canonical() == {"confirmations": 144}
    with pytest.raises(ValidationError):
        TimelockMaturity(-1)
    with pytest.raises(TimelockError):
        validate_maturity(object(), TimelockMaturity(144))  # type: ignore[arg-type]
    with pytest.raises(TimelockError):
        validate_maturity(timelock, object())  # type: ignore[arg-type]
    with pytest.raises(TimelockError):
        validate_maturity(timelock, TimelockMaturity(143))
    with pytest.raises(TimelockError):
        validate_maturity(timelock, TimelockMaturity(144), (143,))
    with pytest.raises(TimelockError):
        validate_maturity(timelock, TimelockMaturity(144), (True,))
    with pytest.raises(TimelockError):
        validate_maturity(timelock, TimelockMaturity(144), ("144",))  # type: ignore[arg-type]


def test_policy_integration_and_errors() -> None:
    wallet, policy = policy_with_timelock()
    buyer = SignerId("buyer")
    assert policy.timelock_signer() is policy.signers[0]
    assert policy.to_canonical()["timelock"] is not None

    no_timelock = BitcoinPolicy(2, wallet.policy.signers, BitcoinNetwork.MAINNET)
    with pytest.raises(PolicyError):
        no_timelock.timelock_signer()

    duplicate = replace(wallet.policy.signers[1], signer_id=buyer)
    with pytest.raises(PolicyError):
        BitcoinPolicy(
            2,
            (wallet.policy.signers[0], duplicate, wallet.policy.signers[2]),
            BitcoinNetwork.MAINNET,
        )
    with pytest.raises(ValidationError):
        BitcoinPolicy(
            2,
            wallet.policy.signers,
            BitcoinNetwork.MAINNET,
            False,
            object(),  # type: ignore[arg-type]
        )
    unknown = TimelockRefund(
        CsvDelay.blocks(1),
        SignerId("nobody"),
        RecoveryPolicy(1, (SignerId("nobody"),)),
    )
    with pytest.raises(PolicyError):
        BitcoinPolicy(
            2,
            wallet.policy.signers,
            BitcoinNetwork.MAINNET,
            False,
            unknown,
        )
    with pytest.raises(ValidationError):
        BtcSigner(
            wallet.policy.signers[0].xpub,
            wallet.policy.signers[0].fingerprint,
            "",
            "0/0",
            BitcoinNetwork.MAINNET,
            "buyer",  # type: ignore[arg-type]
        )


def test_terms_integration() -> None:
    refund = timelock_refund()
    terms = make_terms(timelock=refund)
    assert terms.timelock is refund
    assert terms.timelock.recovery_policy.threshold == 1


def test_timelock_round_trip() -> None:
    wallet, policy, utxo, plan = build_timelock()
    assert plan.path is SettlementPath.TIMELOCK
    assert plan.maturity == TimelockMaturity(144)
    assert plan.tx.vin[0].sequence == 144
    assert plan.action is SettlementAction.REFUND
    unsigned = verify_psbt(plan.psbt_base64, plan)
    assert unsigned.branch is SettlementPath.TIMELOCK
    assert unsigned.quorum is False
    assert unsigned.witness_script == policy.witness_script()

    signed = sign(plan.psbt_base64, wallet.roots[0])
    verified = verify_psbt(signed, plan)
    assert verified.quorum is True
    assert len(verified.signer_pubkeys) == 1
    combined = combine_psbts(plan, (signed, signed))
    final = finalize_psbt(plan, combined)
    assert final.fee == 1500
    assert final.signer_pubkeys == verified.signer_pubkeys
    tx = Transaction.parse(final.raw_tx)
    items = tx.vin[0].witness.items
    assert len(items) == 3
    assert items[1] == b""
    assert items[2] == policy.witness_script()
    assert tx.vin[0].sequence == 144
    checked = verify_final_transaction(final.raw_tx, plan)
    assert checked.txid == final.txid
    assert checked.fee == 1500


def test_nested_timelock_round_trip() -> None:
    wallet, policy, _, plan = build_timelock(wrapped=True)
    signed = sign(plan.psbt_base64, wallet.roots[0])
    final = finalize_psbt(plan, signed)
    tx = Transaction.parse(final.raw_tx)
    script = Script(b"")
    script.push(policy.redeem_script())
    assert tx.vin[0].script_sig.data == script.data
    assert verify_final_transaction(final.raw_tx, plan).fee == 1500


def test_primary_path_with_timelock_policy() -> None:
    wallet, policy = policy_with_timelock()
    utxo = escrow_utxo(policy)
    plan = build_settlement_psbt(policy, payout(), 1_000_000, (utxo,), 1500)
    assert plan.path is SettlementPath.PRIMARY
    assert plan.tx.vin[0].sequence == 0xFFFFFFFE
    first = sign(plan.psbt_base64, wallet.roots[1])
    second = sign(plan.psbt_base64, wallet.roots[2])
    combined = combine_psbts(plan, (first, second))
    assert verify_psbt(combined, plan).branch is SettlementPath.PRIMARY
    final = finalize_psbt(plan, combined)
    items = Transaction.parse(final.raw_tx).vin[0].witness.items
    assert items[-2] == b"\x01"
    assert items[-1] == policy.witness_script()


def test_timelock_builder_rules() -> None:
    wallet, policy = policy_with_timelock()
    utxo = escrow_utxo(policy)
    with pytest.raises(TimelockError):
        build_settlement_psbt(
            policy,
            payout(),
            1_000_000,
            (utxo,),
            1500,
            SettlementAction.REFUND,
            SettlementPath.TIMELOCK,
            TimelockMaturity(143),
        )
    with pytest.raises(TimelockError):
        build_settlement_psbt(
            policy,
            payout(),
            1_000_000,
            (utxo,),
            1500,
            SettlementAction.REFUND,
            SettlementPath.TIMELOCK,
        )
    with pytest.raises(TimelockError):
        build_settlement_psbt(
            policy,
            payout(),
            1_000_000,
            (utxo,),
            1500,
            SettlementAction.RELEASE,
            SettlementPath.TIMELOCK,
            TimelockMaturity(144),
        )
    with pytest.raises(TimelockError):
        build_settlement_psbt(
            policy,
            payout(),
            1_000_000,
            (escrow_utxo(policy, 143),),
            1500,
            SettlementAction.REFUND,
            SettlementPath.TIMELOCK,
            TimelockMaturity(144),
        )
    with pytest.raises(TimelockError):
        build_settlement_psbt(
            policy,
            payout(),
            1_000_000,
            (utxo,),
            1500,
            SettlementAction.RELEASE,
            SettlementPath.PRIMARY,
            TimelockMaturity(144),
        )
    no_timelock = BitcoinPolicy(2, wallet.policy.signers, BitcoinNetwork.MAINNET)
    with pytest.raises(TimelockError):
        build_settlement_psbt(
            no_timelock,
            payout(),
            1_000_000,
            (escrow_utxo(no_timelock),),
            1500,
            SettlementAction.REFUND,
            SettlementPath.TIMELOCK,
            TimelockMaturity(144),
        )
    with pytest.raises(ValidationError):
        build_settlement_psbt(
            policy,
            payout(),
            1_000_000,
            (utxo,),
            1500,
            SettlementAction.REFUND,
            "timelock",  # type: ignore[arg-type]
            TimelockMaturity(144),
        )


def test_timelock_verifier_rejects_sequence() -> None:
    wallet, _, _, plan, signed = signed_timelock()
    psbt = PSBT.from_base64(signed)
    psbt.inputs[0].sequence = 0xFFFFFFFE
    expect_verify(plan, psbt)

    final = finalize_psbt(plan, signed)
    tx = Transaction.parse(final.raw_tx)
    tx.vin[0].sequence = 0xFFFFFFFE
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)


def test_timelock_verifier_rejects_wrong_path_data() -> None:
    wallet, _, _, plan = build_timelock()
    signed = sign(plan.psbt_base64, wallet.roots[0])
    with pytest.raises((VerificationError, SignatureError)):
        verify_psbt(signed, replace(plan, path=SettlementPath.PRIMARY))
    with pytest.raises(VerificationError):
        verify_psbt(signed, replace(plan, maturity=None))
    with pytest.raises(TimelockError):
        verify_psbt(signed, replace(plan, maturity=TimelockMaturity(143)))
    immature = replace(plan, utxos=(replace(plan.utxos[0], confirmations=143),))
    with pytest.raises(TimelockError):
        verify_psbt(signed, immature)
    with pytest.raises(VerificationError):
        verify_psbt(signed, replace(plan, action=SettlementAction.RELEASE))
    with pytest.raises(VerificationError):
        _check_path(replace(plan, action="refund"))  # type: ignore[arg-type]
    with pytest.raises(VerificationError):
        _check_path(replace(plan, path="timelock"))  # type: ignore[arg-type]
    with pytest.raises(VerificationError):
        _check_path(replace(plan, path=SettlementPath.PRIMARY, maturity=TimelockMaturity(144)))
    with pytest.raises(VerificationError):
        _check_path(
            replace(
                plan,
                policy=BitcoinPolicy(2, wallet.policy.signers, BitcoinNetwork.MAINNET),
            )
        )


def test_timelock_verifier_rejects_other_signers() -> None:
    wallet, _, _, plan = build_timelock()
    with pytest.raises(SignatureError):
        verify_psbt(sign(plan.psbt_base64, wallet.roots[1]), plan)
    with pytest.raises(SignatureError):
        verify_psbt(sign(plan.psbt_base64, wallet.roots[2]), plan)


def test_timelock_final_witness_rejected() -> None:
    wallet, policy, _, plan, signed = signed_timelock()
    final = finalize_psbt(plan, signed)
    tx = Transaction.parse(final.raw_tx)

    changed = Transaction.parse(final.raw_tx)
    items = list(changed.vin[0].witness.items)
    items[1] = b"\x01"
    changed.vin[0].witness = Witness(items)
    with pytest.raises(VerificationError):
        verify_final_transaction(changed.serialize(), plan)

    changed = Transaction.parse(final.raw_tx)
    changed.vin[0].witness = Witness([tx.vin[0].witness.items[0], b""])
    with pytest.raises(VerificationError):
        verify_final_transaction(changed.serialize(), plan)

    changed = Transaction.parse(final.raw_tx)
    items = list(changed.vin[0].witness.items)
    items[2] = b"\x51"
    changed.vin[0].witness = Witness(items)
    with pytest.raises(VerificationError):
        verify_final_transaction(changed.serialize(), plan)

    changed = Transaction.parse(final.raw_tx)
    items = list(changed.vin[0].witness.items)
    signature = bytearray(items[0])
    signature[10] ^= 1
    items[0] = bytes(signature)
    changed.vin[0].witness = Witness(items)
    with pytest.raises(SignatureError):
        verify_final_transaction(changed.serialize(), plan)

    changed = Transaction.parse(final.raw_tx)
    changed.vin[0].script_sig = Script(b"\x51")
    with pytest.raises(VerificationError):
        verify_final_transaction(changed.serialize(), plan)

    primary = build_settlement_psbt(
        policy,
        payout(),
        1_000_000,
        (escrow_utxo(policy),),
        1500,
    )
    first = sign(primary.psbt_base64, wallet.roots[1])
    second = sign(primary.psbt_base64, wallet.roots[2])
    primary_final = finalize_psbt(primary, combine_psbts(primary, (first, second)))
    changed = Transaction.parse(primary_final.raw_tx)
    items = list(changed.vin[0].witness.items)
    items[-2] = b"\x00"
    changed.vin[0].witness = Witness(items)
    with pytest.raises(VerificationError):
        verify_final_transaction(changed.serialize(), primary)


def test_timelock_plan_path_edges() -> None:
    wallet, policy, _, plan = build_timelock()
    signed = sign(plan.psbt_base64, wallet.roots[0])
    no_timelock = BitcoinPolicy(2, wallet.policy.signers, BitcoinNetwork.MAINNET)
    with pytest.raises(VerificationError):
        verify_psbt(signed, replace(plan, policy=no_timelock))
    bad_timelock = object.__setattr__(plan.policy.timelock.refund_policy, "threshold", 2)
    assert bad_timelock is None
    with pytest.raises(VerificationError):
        verify_psbt(signed, plan)
    object.__setattr__(plan.policy.timelock.refund_policy, "threshold", 1)
    object.__setattr__(
        plan.policy.timelock.refund_policy,
        "allowed",
        (SignerId("seller"),),
    )
    with pytest.raises(VerificationError):
        verify_psbt(signed, plan)
    object.__setattr__(
        plan.policy.timelock.refund_policy,
        "allowed",
        (SignerId("buyer"),),
    )


def test_timelock_private_helpers() -> None:
    _, policy = policy_with_timelock()
    with pytest.raises(VerificationError):
        _timelock_key(BitcoinPolicy(2, policy.signers, BitcoinNetwork.MAINNET))
    with pytest.raises(VerificationError):
        _timelock_sequence(BitcoinPolicy(2, policy.signers, BitcoinNetwork.MAINNET))
    with pytest.raises(VerificationError):
        _timelock_policy(BitcoinPolicy(2, policy.signers, BitcoinNetwork.MAINNET))
    with pytest.raises(VerificationError):
        _push_int(True)
    with pytest.raises(VerificationError):
        _push_int(65536)
    with pytest.raises(VerificationError):
        _push_bytes(b"")
    with pytest.raises(VerificationError):
        _push_bytes(b"\x00" * 76)
    with pytest.raises(TimelockError):
        object.__setattr__(policy.timelock.delay, "unit", "seconds")
        _timelock_sequence(policy)
    with pytest.raises(TimelockError):
        object.__setattr__(policy.timelock.delay, "unit", CsvUnit.BLOCKS)
        object.__setattr__(policy.timelock.delay, "value", 0)
        _timelock_sequence(policy)
    object.__setattr__(policy.timelock.delay, "value", 144)
    object.__setattr__(policy, "timelock", object())
    with pytest.raises(VerificationError):
        _timelock_key(policy)
    with pytest.raises(VerificationError):
        _timelock_sequence(policy)
    with pytest.raises(VerificationError):
        _timelock_policy(policy)


def test_timelock_invalid_signer_key(monkeypatch) -> None:
    _, policy = policy_with_timelock()
    from multisig_escrow.bitcoin.verify import reconstruct_witness_script

    monkeypatch.setattr(BtcSigner, "public_key", lambda self: b"\x00" * 33)
    with pytest.raises(VerificationError):
        reconstruct_witness_script(policy)


def test_timelock_independent_of_policy_and_builder(monkeypatch) -> None:
    wallet, policy, _, plan, signed = signed_timelock()

    def disabled(*args, **kwargs):
        raise AssertionError("builder called")

    monkeypatch.setattr(BitcoinPolicy, "witness_script", disabled)
    monkeypatch.setattr(BitcoinPolicy, "script_pubkey", disabled)
    monkeypatch.setattr(timelock_module, "build_timelock_script", disabled)
    assert verify_psbt(signed, plan).quorum is True
    assert finalize_psbt(plan, signed).fee == 1500
    assert "build_timelock_script" not in inspect.getsource(verifier)
    assert "build_timelock_script" not in inspect.getsource(finalizer)


def test_timelock_finalizer_defensive_paths(monkeypatch) -> None:
    _, _, _, plan, signed = signed_timelock()
    original = finalizer.PSBT.from_base64
    calls = {"count": 0}

    def flaky(value):
        calls["count"] += 1
        if calls["count"] == 2:
            raise ValueError("parse")
        return original(value)

    with monkeypatch.context() as patch:
        patch.setattr(finalizer.PSBT, "from_base64", flaky)
        with pytest.raises(VerificationError):
            finalize_psbt(plan, signed)

    class FakeVerification:
        quorum = True
        witness_script = plan.policy.witness_script()
        redeem_script = None

    monkeypatch.setattr(finalizer, "verify_psbt", lambda *args, **kwargs: FakeVerification())
    with pytest.raises(SignatureError):
        finalize_psbt(plan, plan.psbt_base64)


def test_timelock_verify_helpers() -> None:
    from multisig_escrow.bitcoin.timelock import _push_int as timelock_push
    from multisig_escrow.bitcoin.verify import (
        _push_int,
        _signature_requirements,
        _timelock_key,
    )

    assert _push_int(0) == b"\x00"
    assert _push_int(1) == b"\x51"
    assert _push_int(17) == b"\x01\x11"
    assert _push_int(144) == b"\x02\x90\x00"
    assert timelock_push(0) == b"\x00"
    assert timelock_push(1) == b"\x51"
    assert timelock_push(17) == b"\x01\x11"
    _, policy = policy_with_timelock()
    object.__setattr__(policy.signers[0], "signer_id", SignerId("nobody"))
    with pytest.raises(VerificationError):
        _timelock_key(policy)
    _, other = policy_with_timelock()
    original = BtcSigner.public_key
    BtcSigner.public_key = lambda self: b"\x00" * 33
    try:
        with pytest.raises(VerificationError):
            _timelock_key(other)
    finally:
        BtcSigner.public_key = original
    wallet, policy = policy_with_timelock()
    utxo = escrow_utxo(policy)
    plan = build_settlement_psbt(policy, payout(), 1_000_000, (utxo,), 1500)
    object.__setattr__(plan.policy, "threshold", 4)
    with pytest.raises(VerificationError):
        _signature_requirements(plan)


def test_policy_descriptor_defensive(monkeypatch) -> None:
    wallet, _ = policy_with_timelock()
    policy = BitcoinPolicy(2, wallet.policy.signers, BitcoinNetwork.MAINNET)
    monkeypatch.setattr(BitcoinPolicy, "descriptor", lambda self: None)
    for method in (
        policy.witness_script,
        policy.redeem_script,
        policy.script_pubkey,
        policy.address,
    ):
        with pytest.raises(PolicyError):
            method()


def test_policy_timelock_signer_mismatch() -> None:
    _, policy = policy_with_timelock()
    object.__setattr__(policy.signers[0], "signer_id", SignerId("nobody"))
    with pytest.raises(PolicyError):
        policy.timelock_signer()


def test_timelock_final_bad_der() -> None:
    _, _, _, plan, signed = signed_timelock()
    final = finalize_psbt(plan, signed)
    tx = Transaction.parse(final.raw_tx)
    items = list(tx.vin[0].witness.items)
    items[0] = b"\x30\x00\x01"
    tx.vin[0].witness = Witness(items)
    with pytest.raises(SignatureError):
        verify_final_transaction(tx.serialize(), plan)


def test_final_threshold_and_input_branches() -> None:
    from tests.test_bitcoin_verify import setup

    wallet, plan = setup()
    combined = combine_psbts(
        plan,
        (
            sign(plan.psbt_base64, wallet.roots[0]),
            sign(plan.psbt_base64, wallet.roots[1]),
        ),
    )
    final = finalize_psbt(plan, combined)
    object.__setattr__(plan.policy, "threshold", 4)
    with pytest.raises(VerificationError):
        verify_final_transaction(final.raw_tx, plan)


def test_timelock_funding_target() -> None:
    _, policy = policy_with_timelock()
    target = BitcoinFundingTarget.from_policy(policy, 1_000_000, 6)
    assert target.descriptor is None
    assert target.script_pubkey == policy.script_pubkey()
    with pytest.raises(ValidationError):
        replace(target, descriptor="wsh(raw)")


def test_timelock_multiple_inputs() -> None:
    wallet, policy = policy_with_timelock()
    first = BtcUtxo(b"\x11" * 32, 0, 1_200_000, policy.script_pubkey(), 200)
    second = BtcUtxo(b"\x22" * 32, 1, 1_200_000, policy.script_pubkey(), 200)
    plan = build_settlement_psbt(
        policy,
        payout(),
        2_000_000,
        (first, second),
        2_000,
        SettlementAction.REFUND,
        SettlementPath.TIMELOCK,
        TimelockMaturity(144),
    )
    assert [item.sequence for item in plan.tx.vin] == [144, 144]
    signed = sign(plan.psbt_base64, wallet.roots[0])
    final = finalize_psbt(plan, signed)
    tx = Transaction.parse(final.raw_tx)
    assert len(tx.vin) == 2
    assert all(len(item.witness.items) == 3 for item in tx.vin)
    assert verify_final_transaction(final.raw_tx, plan).fee == 2_000


def test_timelock_refund_signer_resolution() -> None:
    wallet, policy = policy_with_timelock(signer="seller")
    utxo = escrow_utxo(policy)
    plan = build_settlement_psbt(
        policy,
        payout(),
        1_000_000,
        (utxo,),
        1500,
        SettlementAction.REFUND,
        SettlementPath.TIMELOCK,
        TimelockMaturity(144),
    )
    with pytest.raises(SignatureError):
        verify_psbt(sign(plan.psbt_base64, wallet.roots[0]), plan)
    signed = sign(plan.psbt_base64, wallet.roots[1])
    assert verify_psbt(signed, plan).quorum is True
    assert finalize_psbt(plan, signed).signer_pubkeys == (
        policy.signers[1].public_key(),
    )
