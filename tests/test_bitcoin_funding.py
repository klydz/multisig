from __future__ import annotations

from dataclasses import replace

import pytest

from multisig_escrow.bitcoin import (
    BitcoinFundingEvidence,
    BitcoinFundingTarget,
    BitcoinNetwork,
    BitcoinPolicy,
    BtcUtxo,
    validate_funding,
)
from multisig_escrow.core import FundingError, ValidationError
from tests.test_bitcoin_keys import main_signers

try:
    from embit.script import Script
    from embit.transaction import Transaction, TransactionInput, TransactionOutput
except ImportError:
    Script = None


def target() -> BitcoinFundingTarget:
    policy = BitcoinPolicy(2, main_signers(), BitcoinNetwork.MAINNET)
    return BitcoinFundingTarget.from_policy(policy, 1_000_000, 3, 1000)


def funding_tx(script: bytes, amount: int, outputs: int = 1):
    vout = [TransactionOutput(amount, Script(script)) for _ in range(outputs)]
    vin = [TransactionInput(b"\x11" * 32, 0, sequence=0xFFFFFFFE)]
    tx = Transaction(version=2, vin=vin, vout=vout)
    return tx.serialize(), tx.txid()[::-1]


def evidence(*, script: bytes | None = None, amount: int = 1_000_000, confirmations: int = 6):
    target_value = target()
    raw, txid = funding_tx(script or target_value.script_pubkey, amount)
    return BitcoinFundingEvidence(
        raw_tx=raw,
        txid=txid,
        output_index=0,
        amount=amount,
        confirmations=confirmations,
        block_height=10,
    )


def test_valid_funding() -> None:
    item = target()
    utxo = validate_funding(item, evidence())
    assert utxo.amount == 1_000_000
    assert utxo.txid == evidence().txid
    assert utxo.script_pubkey == item.script_pubkey
    assert utxo.confirmations == 6
    assert utxo.block_height == 10


def test_tolerance() -> None:
    item = target()
    utxo = validate_funding(item, evidence(amount=1_000_500))
    assert utxo.amount == 1_000_500


def test_script_mismatch() -> None:
    other = BitcoinPolicy(2, main_signers(), BitcoinNetwork.MAINNET, True)
    with pytest.raises(FundingError):
        validate_funding(target(), evidence(script=other.script_pubkey()))


def test_amount_mismatch() -> None:
    with pytest.raises(FundingError):
        validate_funding(target(), evidence(amount=999_999))
    with pytest.raises(FundingError):
        validate_funding(target(), evidence(amount=1_001_001))


def test_confirmation_mismatch() -> None:
    with pytest.raises(FundingError):
        validate_funding(target(), evidence(confirmations=2))


def test_txid_and_index_mismatch() -> None:
    item = target()
    item_evidence = evidence()
    bad_txid = replace(item_evidence, txid=b"\x00" * 32)
    with pytest.raises(FundingError):
        validate_funding(item, bad_txid)
    bad_index = replace(item_evidence, output_index=1)
    with pytest.raises(FundingError):
        validate_funding(item, bad_index)


def test_evidence_amount_mismatch() -> None:
    item_evidence = evidence()
    with pytest.raises(FundingError):
        validate_funding(target(), replace(item_evidence, amount=1))


def test_bad_raw_tx() -> None:
    item_evidence = evidence()
    with pytest.raises(ValidationError):
        replace(item_evidence, raw_tx=b"")
    with pytest.raises(FundingError):
        validate_funding(target(), replace(item_evidence, raw_tx=b"bad"))


def test_target_validation() -> None:
    item = target()
    for change in (
        {"address": "bad"},
        {"script_pubkey": b"\x00"},
        {"descriptor": "bad"},
        {"amount": 0},
        {"confirmations": 0},
        {"tolerance": -1},
    ):
        with pytest.raises(ValidationError):
            replace(item, **change)
    with pytest.raises(ValidationError):
        replace(item, policy=object())


def test_utxo_validation() -> None:
    item = target()
    with pytest.raises(ValidationError):
        BtcUtxo(b"\x00" * 31, 0, 1, item.script_pubkey, 1)
    with pytest.raises(ValidationError):
        BtcUtxo(b"\x00" * 32, -1, 1, item.script_pubkey, 1)
    with pytest.raises(ValidationError):
        BtcUtxo(b"\x00" * 32, 0, 0, item.script_pubkey, 1)
    with pytest.raises(ValidationError):
        BtcUtxo(b"\x00" * 32, 0, 1, b"", 1)
    with pytest.raises(ValidationError):
        BtcUtxo(b"\x00" * 32, 0, 1, item.script_pubkey, -1)


def test_funding_multiple_outputs() -> None:
    item = target()
    raw, txid = funding_tx(item.script_pubkey, 1_000_000, outputs=2)
    item_evidence = BitcoinFundingEvidence(raw, txid, 1, 1_000_000, 6)
    assert validate_funding(item, item_evidence).output_index == 1


def test_target_address_mismatch() -> None:
    item = target()
    from tests.bitcoin_vectors import TEST_ADDRESS

    with pytest.raises(ValidationError):
        replace(item, address=TEST_ADDRESS)


def test_validate_types() -> None:
    item = target()
    with pytest.raises(FundingError):
        validate_funding(object(), evidence())  # type: ignore[arg-type]
    with pytest.raises(FundingError):
        validate_funding(item, object())  # type: ignore[arg-type]


def test_utxo_canonical() -> None:
    item = target()
    utxo = validate_funding(item, evidence())
    data = utxo.to_canonical()
    assert data["txid"] == utxo.txid.hex()
    assert data["script_pubkey"] == utxo.script_pubkey
