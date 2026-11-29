from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest

from multisig_escrow import (
    BitcoinEscrow,
    EvmEscrow,
    MemoryStore,
    TermsError,
    ValidationError,
    require_trusted_terms,
)
from multisig_escrow.monero import MoneroEscrow
from tests import test_facade_bitcoin as btc
from tests import test_facade_evm as evm
from tests.test_monero_foundation import _pre_signed_setup


def test_trusted_terms_helper_accepts_matching_anchor() -> None:
    clock, _wallet, escrow, store, _target, _evidence, _utxo = btc.setup()
    loaded = BitcoinEscrow.load(escrow.terms.escrow_id, store=store, clock=clock)
    assert require_trusted_terms(loaded.record, loaded.terms_hash) is loaded.record


def test_trusted_terms_helper_rejects_wrong_anchor_and_broken_record() -> None:
    clock, _wallet, escrow, store, _target, _evidence, _utxo = btc.setup()
    loaded = BitcoinEscrow.load(escrow.terms.escrow_id, store=store, clock=clock)
    with pytest.raises(TermsError):
        require_trusted_terms(loaded.record, b"\x00" * 32)
    with pytest.raises(ValidationError):
        require_trusted_terms(object(), loaded.terms_hash)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        require_trusted_terms(loaded.record, "not-a-hash")  # type: ignore[arg-type]
    broken = replace(loaded.record, terms_hash=b"\x00" * 32)
    with pytest.raises(TermsError):
        require_trusted_terms(broken, loaded.terms_hash)


def test_load_without_anchor_is_possible_but_unsafe() -> None:
    clock, _wallet, escrow, store, _target, _evidence, _utxo = btc.setup()
    loaded = BitcoinEscrow.load(escrow.terms.escrow_id, store=store, clock=clock)
    trusted = loaded.terms_hash
    forged_terms = replace(
        loaded.record.terms,
        funding_deadline=loaded.record.terms.funding_deadline + timedelta(days=1),
    )
    forged = replace(
        loaded.record,
        terms=forged_terms,
        terms_hash=forged_terms.terms_hash,
    )
    store._records[escrow.terms.escrow_id.value] = forged  # type: ignore[attr-defined]
    unsafe = BitcoinEscrow.load(escrow.terms.escrow_id, store=store, clock=clock)
    assert unsafe.record.terms.funding_deadline == forged_terms.funding_deadline
    with pytest.raises(TermsError):
        BitcoinEscrow.load(
            escrow.terms.escrow_id,
            store=store,
            clock=clock,
            trusted_terms_hash=trusted,
        )


def test_bitcoin_evm_and_monero_load_accept_optional_trusted_hash() -> None:
    clock, _wallet, btc_escrow, btc_store, _target, _evidence, _utxo = btc.setup()
    loaded = BitcoinEscrow.load(
        btc_escrow.terms.escrow_id,
        store=btc_store,
        clock=clock,
        trusted_terms_hash=btc_escrow.terms_hash,
    )
    assert loaded.terms_hash == btc_escrow.terms_hash
    with pytest.raises(TermsError):
        BitcoinEscrow.load(
            btc_escrow.terms.escrow_id,
            store=btc_store,
            clock=clock,
            trusted_terms_hash=b"\x00" * 32,
        )

    evm_clock, evm_escrow, evm_store = evm.create()
    evm_loaded = EvmEscrow.load(
        evm_escrow.terms.escrow_id,
        store=evm_store,
        clock=evm_clock,
        trusted_terms_hash=evm_escrow.terms_hash,
    )
    assert evm_loaded.terms_hash == evm_escrow.terms_hash
    with pytest.raises(TermsError):
        EvmEscrow.load(
            evm_escrow.terms.escrow_id,
            store=evm_store,
            clock=evm_clock,
            trusted_terms_hash=b"\x00" * 32,
        )

    monero_terms, _private, _key, _image, _plan = _pre_signed_setup()
    monero_store = MemoryStore()
    monero_clock = btc.ManualClock()
    monero = MoneroEscrow.create(monero_terms, store=monero_store, clock=monero_clock)
    monero_loaded = MoneroEscrow.load(
        monero.terms.escrow_id,
        monero_terms,
        monero_store,
        monero_clock,
        trusted_terms_hash=monero.terms_hash,
    )
    assert monero_loaded.terms_hash == monero.terms_hash
    with pytest.raises(TermsError):
        MoneroEscrow.load(
            monero.terms.escrow_id,
            monero_terms,
            monero_store,
            monero_clock,
            trusted_terms_hash=b"\x00" * 32,
        )
