from __future__ import annotations

import inspect

import pytest

from multisig_escrow.bitcoin import (
    BitcoinNetwork,
    BtcPayout,
    BtcUtxo,
    build_settlement_psbt,
    combine_psbts,
    finalize_psbt,
    verify_final_transaction,
    verify_psbt,
)
from multisig_escrow.bitcoin import finalize as finalizer
from multisig_escrow.bitcoin import psbt as builder
from multisig_escrow.bitcoin import verify as verifier
from multisig_escrow.core import SignatureError, VerificationError
from tests.bitcoin_vectors import MAIN_ADDRESS
from tests.btc_signer import make_wallet, sign

try:
    from embit import ec
    from embit.psbt import PSBT, OutputScope
    from embit.script import Script, Witness
    from embit.transaction import Transaction, TransactionOutput
except ImportError:
    PSBT = None


def setup(wrapped: bool = False):
    wallet = make_wallet(wrapped)
    payout = BtcPayout.from_address(MAIN_ADDRESS, BitcoinNetwork.MAINNET)
    utxo = BtcUtxo(b"\x11" * 32, 1, 1_200_000, wallet.policy.script_pubkey(), 6)
    plan = build_settlement_psbt(
        wallet.policy,
        payout,
        1_000_000,
        (utxo,),
        1500,
    )
    return wallet, plan


def test_unsigned_verify() -> None:
    _, plan = setup()
    result = verify_psbt(plan.psbt_base64, plan)
    assert result.quorum is False
    assert result.signer_pubkeys == ()
    assert result.fee == 1500
    assert len(result.inputs) == 1
    assert len(result.outputs) == 2
    assert result.outputs[0].kind == "payout"
    assert result.outputs[1].kind == "change"
    assert result.witness_script == plan.policy.witness_script()
    assert result.branch.value == "primary"


def test_partial_and_combined_verify() -> None:
    wallet, plan = setup()
    first = sign(plan.psbt_base64, wallet.roots[0])
    partial = verify_psbt(first, plan)
    assert partial.quorum is False
    assert len(partial.signer_pubkeys) == 1
    second = sign(plan.psbt_base64, wallet.roots[1])
    combined = combine_psbts(plan, (first, second))
    result = verify_psbt(combined, plan)
    assert result.quorum is True
    assert len(result.signer_pubkeys) == 2


def test_round_trip_native() -> None:
    wallet, plan = setup()
    first = sign(plan.psbt_base64, wallet.roots[0])
    second = sign(plan.psbt_base64, wallet.roots[1])
    combined = combine_psbts(plan, (first, second))
    final = finalize_psbt(plan, combined)
    assert final.txid == verify_psbt(combined, plan).unsigned_txid
    assert final.vsize > 0
    assert final.fee == 1500
    checked = verify_final_transaction(final.raw_tx, plan)
    assert checked.raw_tx == final.raw_tx
    assert len(checked.signer_pubkeys) == 2


def test_round_trip_nested() -> None:
    wallet, plan = setup(wrapped=True)
    first = sign(plan.psbt_base64, wallet.roots[0])
    second = sign(plan.psbt_base64, wallet.roots[1])
    combined = combine_psbts(plan, (first, second))
    final = finalize_psbt(plan, combined)
    assert len(final.raw_tx) > 0
    assert verify_final_transaction(final.raw_tx, plan).txid == final.txid


def test_combine_deterministic() -> None:
    wallet, plan = setup()
    first = sign(plan.psbt_base64, wallet.roots[0])
    second = sign(plan.psbt_base64, wallet.roots[1])
    left = combine_psbts(plan, (first, second))
    right = combine_psbts(plan, (second, first))
    assert left == right
    assert finalize_psbt(plan, left).raw_tx == finalize_psbt(plan, right).raw_tx


def test_finalize_requires_quorum() -> None:
    wallet, plan = setup()
    partial = sign(plan.psbt_base64, wallet.roots[0])
    with pytest.raises(SignatureError):
        finalize_psbt(plan, partial)


def test_mutated_psbt_rejected() -> None:
    wallet, plan = setup()
    signed = sign(plan.psbt_base64, wallet.roots[0])
    psbt = PSBT.from_base64(signed)

    def expect() -> None:
        with pytest.raises((VerificationError, SignatureError)):
            verify_psbt(psbt.to_base64(), plan)

    original = psbt.outputs[0].value
    psbt.outputs[0].value = original + 1
    expect()
    psbt.outputs[0].value = original

    original_script = psbt.outputs[0].script_pubkey
    psbt.outputs[0].script_pubkey = Script(b"\x51")
    expect()
    psbt.outputs[0].script_pubkey = original_script

    original_sequence = psbt.inputs[0].sequence
    psbt.inputs[0].sequence = 0xFFFFFFFD
    expect()
    psbt.inputs[0].sequence = original_sequence

    original_amount = psbt.inputs[0].witness_utxo.value
    psbt.inputs[0].witness_utxo.value = original_amount + 1
    expect()
    psbt.inputs[0].witness_utxo.value = original_amount

    original_witness = psbt.inputs[0].witness_script
    psbt.inputs[0].witness_script = Script(b"\x51")
    expect()
    psbt.inputs[0].witness_script = original_witness

    original_sighash = psbt.inputs[0].sighash_type
    psbt.inputs[0].sighash_type = 2
    expect()
    psbt.inputs[0].sighash_type = original_sighash

    psbt.inputs[0].bip32_derivations.clear()
    expect()


def test_mutated_signature_rejected() -> None:
    wallet, plan = setup()
    signed = sign(plan.psbt_base64, wallet.roots[0])
    psbt = PSBT.from_base64(signed)
    pub, signature = next(iter(psbt.inputs[0].partial_sigs.items()))
    psbt.inputs[0].partial_sigs[pub] = signature[:-1] + b"\x02"
    with pytest.raises(SignatureError):
        verify_psbt(psbt.to_base64(), plan)


def test_unexpected_signer_rejected() -> None:
    wallet, plan = setup()
    signed = sign(plan.psbt_base64, wallet.roots[0])
    psbt = PSBT.from_base64(signed)
    extra = ec.PublicKey.parse(
        bytes.fromhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
    )
    psbt.inputs[0].partial_sigs[extra] = b"\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    with pytest.raises(SignatureError):
        verify_psbt(psbt.to_base64(), plan)


def test_unknown_input_output_fields_rejected() -> None:
    _, plan = setup()
    psbt = PSBT.from_base64(plan.psbt_base64)
    psbt.inputs[0].unknown[b"\xfc\x01"] = b"x"
    with pytest.raises(VerificationError):
        verify_psbt(psbt.to_base64(), plan)
    psbt = PSBT.from_base64(plan.psbt_base64)
    psbt.outputs[0].unknown[b"\xfc\x01"] = b"x"
    with pytest.raises(VerificationError):
        verify_psbt(psbt.to_base64(), plan)


def test_psbt_v2_rejected() -> None:
    _, plan = setup()
    psbt = PSBT.from_base64(plan.psbt_base64)
    psbt.version = 2
    with pytest.raises((VerificationError, ValueError)):
        verify_psbt(psbt.to_base64(), plan)


def test_extra_output_rejected() -> None:
    _, plan = setup()
    psbt = PSBT.from_base64(plan.psbt_base64)
    extra = TransactionOutput(1, Script(b"\x51"))
    psbt.tx.vout.append(extra)
    psbt.outputs.append(OutputScope(vout=extra))
    with pytest.raises(VerificationError):
        verify_psbt(psbt.to_base64(), plan)


def test_combine_rejects_mutated_psbt() -> None:
    wallet, plan = setup()
    first = sign(plan.psbt_base64, wallet.roots[0])
    second = sign(plan.psbt_base64, wallet.roots[1])
    psbt = PSBT.from_base64(second)
    psbt.outputs[0].value += 1
    with pytest.raises(VerificationError):
        combine_psbts(plan, (first, psbt.to_base64()))


def test_final_transaction_tamper_rejected() -> None:
    wallet, plan = setup()
    combined = combine_psbts(
        plan,
        (
            sign(plan.psbt_base64, wallet.roots[0]),
            sign(plan.psbt_base64, wallet.roots[1]),
        ),
    )
    final = finalize_psbt(plan, combined)
    tx = Transaction.parse(final.raw_tx)
    tx.vout[0].value += 1
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)
    tx = Transaction.parse(final.raw_tx)
    tx.vin[0].witness = Witness([b"", b"\x30", b"\x01", b"\x51"])
    with pytest.raises((VerificationError, SignatureError)):
        verify_final_transaction(tx.serialize(), plan)


def test_verifier_does_not_use_builder() -> None:
    assert not hasattr(verifier, "BitcoinSettlementPlan")
    assert not hasattr(finalizer, "BitcoinSettlementPlan")
    assert "build_settlement_psbt" not in inspect.getsource(verifier)
    assert "build_settlement_psbt" not in inspect.getsource(finalizer)


def test_verifier_survives_builder_failure(monkeypatch) -> None:
    wallet, plan = setup()
    combined = combine_psbts(
        plan,
        (
            sign(plan.psbt_base64, wallet.roots[0]),
            sign(plan.psbt_base64, wallet.roots[1]),
        ),
    )
    monkeypatch.setattr(builder, "build_settlement_psbt", lambda *args, **kwargs: None)
    assert verify_psbt(combined, plan).quorum is True
    assert finalize_psbt(plan, combined).fee == 1500


def _der_int(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return raw


def _high_s(signature: bytes) -> bytes:
    der = signature[:-1]
    r_len = der[3]
    r = int.from_bytes(der[4 : 4 + r_len], "big")
    s_pos = 4 + r_len + 2
    s = int.from_bytes(der[s_pos:], "big")
    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    high = n - s
    r_bytes = _der_int(r)
    s_bytes = _der_int(high)
    body = b"\x02" + bytes([len(r_bytes)]) + r_bytes + b"\x02" + bytes([len(s_bytes)]) + s_bytes
    return b"\x30" + bytes([len(body)]) + body + b"\x01"


def test_high_s_rejected() -> None:
    wallet, plan = setup()
    signed = sign(plan.psbt_base64, wallet.roots[0])
    psbt = PSBT.from_base64(signed)
    pub, signature = next(iter(psbt.inputs[0].partial_sigs.items()))
    psbt.inputs[0].partial_sigs[pub] = _high_s(signature)
    with pytest.raises(SignatureError):
        verify_psbt(psbt.to_base64(), plan)


def test_strict_der_rejected() -> None:
    wallet, plan = setup()
    signed = sign(plan.psbt_base64, wallet.roots[0])
    psbt = PSBT.from_base64(signed)
    pub, _ = next(iter(psbt.inputs[0].partial_sigs.items()))
    psbt.inputs[0].partial_sigs[pub] = b"\x30\x00\x01"
    with pytest.raises(SignatureError):
        verify_psbt(psbt.to_base64(), plan)


def test_alternate_signer_subset() -> None:
    wallet, plan = setup()
    combined = combine_psbts(
        plan,
        (
            sign(plan.psbt_base64, wallet.roots[1]),
            sign(plan.psbt_base64, wallet.roots[2]),
        ),
    )
    final = finalize_psbt(plan, combined)
    assert verify_final_transaction(final.raw_tx, plan).fee == 1500
