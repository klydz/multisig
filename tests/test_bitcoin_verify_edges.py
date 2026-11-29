from __future__ import annotations

from dataclasses import replace

import pytest

from multisig_escrow.bitcoin import (
    BtcPayout,
    BtcUtxo,
    build_settlement_psbt,
    combine_psbts,
    finalize_psbt,
    verify_final_transaction,
    verify_psbt,
)
from multisig_escrow.bitcoin.verify import reconstruct_witness_script
from multisig_escrow.core import SignatureError, VerificationError
from tests.bitcoin_vectors import MAIN_ADDRESS
from tests.btc_signer import sign
from tests.test_bitcoin_verify import setup

try:
    from embit.psbt import PSBT
    from embit.script import Script, Witness
    from embit.transaction import Transaction, TransactionOutput
except ImportError:
    PSBT = None


def signed(plan, root):
    return PSBT.from_base64(sign(plan.psbt_base64, root))


def expect_verify(plan, psbt) -> None:
    with pytest.raises((VerificationError, SignatureError)):
        verify_psbt(psbt.to_base64(), plan)


def test_bad_der_shapes() -> None:
    wallet, plan = setup()
    base = signed(plan, wallet.roots[0])
    pub = next(iter(base.inputs[0].partial_sigs))
    malformed = (
        b"\x31\x06\x02\x01\x01\x02\x01\x01\x01",
        b"\x30\x06\x03\x01\x01\x02\x01\x01\x01",
        b"\x30\x07\x02\x02\x80\x01\x02\x01\x01\x01",
        b"\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01",
        b"\x30\x06\x02\x01\x00\x02\x01\x01\x01",
    )
    for signature in malformed:
        psbt = signed(plan, wallet.roots[0])
        psbt.inputs[0].partial_sigs[pub] = signature
        with pytest.raises(SignatureError):
            verify_psbt(psbt.to_base64(), plan)


def test_invalid_ecdsa_rejected() -> None:
    wallet, plan = setup()
    psbt = signed(plan, wallet.roots[0])
    pub, signature = next(iter(psbt.inputs[0].partial_sigs.items()))
    changed = bytearray(signature)
    changed[10] ^= 1
    psbt.inputs[0].partial_sigs[pub] = bytes(changed)
    with pytest.raises(SignatureError):
        verify_psbt(psbt.to_base64(), plan)


def test_metadata_edges() -> None:
    wallet, plan = setup()
    psbt = signed(plan, wallet.roots[0])
    psbt.inputs[0].txid = b"\x00" * 32
    expect_verify(plan, psbt)

    psbt = signed(plan, wallet.roots[0])
    psbt.inputs[0].non_witness_utxo = Transaction()
    expect_verify(plan, psbt)

    psbt = signed(plan, wallet.roots[0])
    psbt.inputs[0].final_scriptsig = Script(b"")
    expect_verify(plan, psbt)

    psbt = signed(plan, wallet.roots[0])
    psbt.inputs[0].witness_utxo = None
    expect_verify(plan, psbt)

    psbt = signed(plan, wallet.roots[0])
    psbt.inputs[0].redeem_script = Script(b"\x51")
    expect_verify(plan, psbt)

    nested_wallet, nested_plan = setup(wrapped=True)
    nested = signed(nested_plan, nested_wallet.roots[0])
    nested.inputs[0].redeem_script = Script(b"\x51")
    expect_verify(nested_plan, nested)


def test_bad_plan_change_and_inputs() -> None:
    wallet, plan = setup()
    expect_verify(replace(plan, change=plan.change + 1), PSBT.from_base64(plan.psbt_base64))
    with pytest.raises(VerificationError):
        verify_psbt(plan.psbt_base64, replace(plan, change=plan.change + 1))


def test_psbt_input_errors() -> None:
    _, plan = setup()
    with pytest.raises(VerificationError):
        verify_psbt(1, plan)  # type: ignore[arg-type]
    with pytest.raises(VerificationError):
        verify_psbt("not base64", plan)
    with pytest.raises(VerificationError):
        combine_psbts(plan, ())


def test_reconstruct_script_type() -> None:
    with pytest.raises(VerificationError):
        reconstruct_witness_script(object())  # type: ignore[arg-type]


def test_final_tx_edges() -> None:
    wallet, plan = setup()
    combined = combine_psbts(
        plan,
        (
            sign(plan.psbt_base64, wallet.roots[0]),
            sign(plan.psbt_base64, wallet.roots[1]),
        ),
    )
    final = finalize_psbt(plan, combined)
    assert final.tx_hex == final.raw_tx.hex()

    with pytest.raises(VerificationError):
        verify_final_transaction(b"bad", plan)

    tx = Transaction.parse(final.raw_tx)
    tx.version = 1
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)

    tx = Transaction.parse(final.raw_tx)
    tx.vout.pop()
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)

    tx = Transaction.parse(final.raw_tx)
    tx.vout[0].value += 1
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)

    tx = Transaction.parse(final.raw_tx)
    tx.vin.pop()
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)

    tx = Transaction.parse(final.raw_tx)
    tx.vin[0].txid = b"\x00" * 32
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)

    tx = Transaction.parse(final.raw_tx)
    tx.vin[0].sequence = 0xFFFFFFFE
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)

    tx = Transaction.parse(final.raw_tx)
    tx.vin[0].script_sig = Script(b"\x51")
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)

    tx = Transaction.parse(final.raw_tx)
    tx.vin[0].witness = Witness([])
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)

    tx = Transaction.parse(final.raw_tx)
    items = list(tx.vin[0].witness.items)
    items[-2] = b"\x00"
    tx.vin[0].witness = Witness(items)
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)

    tx = Transaction.parse(final.raw_tx)
    tx.vout[0].value += 1
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)


def test_strict_der_direct() -> None:
    from multisig_escrow.bitcoin.verify import _strict_der

    for signature in (
        b"",
        b"\x31\x06\x02\x01\x01\x02\x01\x01",
        b"\x30\x06\x03\x01\x01\x02\x01\x01",
        b"\x30\x06\x02\x00\x02\x01\x01",
        b"\x30\x06\x02\x01\x01\x03\x01\x01",
        b"\x30\x07\x02\x01\x01\x02\x02\x01",
    ):
        with pytest.raises(SignatureError):
            _strict_der(signature)


def test_global_unknown_and_header() -> None:
    wallet, plan = setup()
    psbt = signed(plan, wallet.roots[0])
    psbt.unknown[b"\xfc\x01"] = b"x"
    expect_verify(plan, psbt)

    psbt = signed(plan, wallet.roots[0])
    psbt.tx_version = 1
    expect_verify(plan, psbt)


def test_nested_script_sig_rejected() -> None:
    wallet, plan = setup(wrapped=True)
    combined = combine_psbts(
        plan,
        (
            sign(plan.psbt_base64, wallet.roots[0]),
            sign(plan.psbt_base64, wallet.roots[1]),
        ),
    )
    final = finalize_psbt(plan, combined)
    tx = Transaction.parse(final.raw_tx)
    tx.vin[0].script_sig = Script(b"\x51")
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)


def test_final_witness_signature_rejected() -> None:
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
    items = list(tx.vin[0].witness.items)
    changed = bytearray(items[1])
    changed[5] ^= 1
    items[1] = bytes(changed)
    tx.vin[0].witness = Witness(items)
    with pytest.raises(SignatureError):
        verify_final_transaction(tx.serialize(), plan)


def test_der_internal_paths() -> None:
    from multisig_escrow.bitcoin.verify import _der_int, _strict_der

    for value in (b"", b"\x80", b"\x00\x01", b"\x00"):
        with pytest.raises(SignatureError):
            _der_int(value)
    for value in (
        b"\x30\x07\x02\x00\x02\x02\x01\x01\x01",
        b"\x30\x07\x02\x01\x01\x02\x00\x01\x01",
    ):
        with pytest.raises(SignatureError):
            _strict_der(value)


def test_reconstruct_script_edges(monkeypatch) -> None:
    from multisig_escrow.bitcoin.keys import BtcSigner
    from multisig_escrow.bitcoin.verify import reconstruct_witness_script
    from tests.btc_signer import make_wallet

    wallet = make_wallet()
    policy = wallet.policy
    monkeypatch.setattr(BtcSigner, "public_key", lambda self: b"\x00" * 33)
    with pytest.raises(VerificationError):
        reconstruct_witness_script(policy)
    monkeypatch.undo()
    monkeypatch.setattr(BtcSigner, "public_key", lambda self: b"\x02" + b"\x01" * 32)
    with pytest.raises(VerificationError):
        reconstruct_witness_script(policy)
    monkeypatch.undo()
    object.__setattr__(policy, "threshold", 4)
    with pytest.raises(VerificationError):
        reconstruct_witness_script(policy)


def test_input_scope_count_rejected() -> None:
    wallet, plan = setup()
    psbt = signed(plan, wallet.roots[0])
    psbt.inputs.pop()
    with pytest.raises(VerificationError):
        verify_psbt(psbt.to_base64(), plan)


def test_final_input_count_rejected() -> None:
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
    tx.vin.pop()
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)


def test_final_bad_der_rejected() -> None:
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
    items = list(tx.vin[0].witness.items)
    items[1] = b"\x30\x00\x01"
    tx.vin[0].witness = Witness(items)
    with pytest.raises(SignatureError):
        verify_final_transaction(tx.serialize(), plan)


def test_high_s_direct() -> None:
    from multisig_escrow.bitcoin.verify import _strict_der
    from tests.test_bitcoin_verify import _high_s

    wallet, plan = setup()
    psbt = signed(plan, wallet.roots[0])
    _, signature = next(iter(psbt.inputs[0].partial_sigs.items()))
    with pytest.raises(SignatureError):
        _strict_der(_high_s(signature)[:-1])


def test_invalid_public_key_signature() -> None:
    from multisig_escrow.bitcoin.verify import _check_signature

    wallet, plan = setup()
    psbt = signed(plan, wallet.roots[0])
    _, signature = next(iter(psbt.inputs[0].partial_sigs.items()))
    with pytest.raises(SignatureError):
        _check_signature(b"\x00" * 33, signature, b"\x00" * 32)


def test_metadata_scope_edges() -> None:
    from multisig_escrow.bitcoin.verify import _check_metadata

    wallet, plan = setup()
    psbt = signed(plan, wallet.roots[0])
    psbt.inputs.clear()
    with pytest.raises(VerificationError):
        _check_metadata(psbt, plan)

    psbt = signed(plan, wallet.roots[0])
    psbt.inputs[0].non_witness_utxo = Transaction()
    with pytest.raises(VerificationError):
        _check_metadata(psbt, plan)

    psbt = signed(plan, wallet.roots[0])
    psbt.inputs[0].final_scriptsig = Script(b"")
    with pytest.raises(VerificationError):
        _check_metadata(psbt, plan)

    psbt = signed(plan, wallet.roots[0])
    psbt.inputs[0].witness_script = Script(b"\x51")
    with pytest.raises(VerificationError):
        _check_metadata(psbt, plan)


def test_exact_change_verify() -> None:
    wallet, plan = setup()
    source = BtcUtxo(
        b"\x11" * 32,
        1,
        1_200_000,
        plan.policy.script_pubkey(),
        6,
    )
    payout = BtcPayout.from_address(MAIN_ADDRESS, plan.policy.network)
    exact = build_settlement_psbt(
        plan.policy,
        payout,
        1_000_000,
        (source,),
        200_000,
    )
    assert exact.change == 0
    assert verify_psbt(exact.psbt_base64, exact).quorum is False


def test_final_empty_inputs_rejected() -> None:
    wallet, plan = setup()
    combined = combine_psbts(
        plan,
        (
            sign(plan.psbt_base64, wallet.roots[0]),
            sign(plan.psbt_base64, wallet.roots[1]),
        ),
    )
    final = finalize_psbt(plan, combined)
    tx = Transaction(version=2, vin=[], vout=Transaction.parse(final.raw_tx).vout)
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)


def test_witness_utxo_script_mutation() -> None:
    wallet, plan = setup()
    psbt = signed(plan, wallet.roots[0])
    psbt.inputs[0].witness_utxo = TransactionOutput(
        psbt.inputs[0].witness_utxo.value,
        Script(b"\x51"),
    )
    expect_verify(plan, psbt)


def test_signed_psbt_metadata_rejected(monkeypatch) -> None:
    from multisig_escrow.bitcoin.verify import _check_metadata

    wallet, plan = setup()
    psbt = signed(plan, wallet.roots[0])
    original = PSBT.tx

    def signed_tx(self):
        tx = original.__get__(self, type(self))
        tx.vin[0].script_sig = Script(b"\x51")
        return tx

    monkeypatch.setattr(PSBT, "tx", property(signed_tx))
    with pytest.raises(VerificationError):
        _check_metadata(psbt, plan)


def test_psbt_scope_count_rejected(monkeypatch) -> None:
    from multisig_escrow.bitcoin.verify import _check_metadata

    wallet, plan = setup()
    psbt = signed(plan, wallet.roots[0])
    base = psbt.tx
    monkeypatch.setattr(PSBT, "tx", property(lambda self: base))
    psbt.inputs.clear()
    with pytest.raises(VerificationError):
        _check_metadata(psbt, plan)


def test_duplicate_partial_signer_rejected() -> None:
    from multisig_escrow.bitcoin.verify import _check_signatures

    wallet, plan = setup()
    psbt = signed(plan, wallet.roots[0])
    pub, signature = next(iter(psbt.inputs[0].partial_sigs.items()))

    class Duplicate(dict):
        def items(self):
            return iter(((pub, signature), (pub, signature)))

    psbt.inputs[0].partial_sigs = Duplicate({pub: signature})
    with pytest.raises(SignatureError):
        _check_signatures(psbt, plan)


def test_final_two_inputs_rejected() -> None:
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
    tx.vin.append(tx.vin[0])
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)
