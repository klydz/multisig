"""Adversarial audit PoCs.

These tests encode the secure expectation for the audit findings. Findings
AUD-01 through AUD-11 are fixed and the tests are now passing regressions.
AUD-12 remains a native-verifier deployment-boundary item.

Run with::

    pytest -q tests/test_audit_findings.py
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from multisig_escrow.core import (
    ChainTip,
    EscrowId,
    SignerId,
)
from multisig_escrow.core.errors import (
    FreshnessError,
    SettlementError,
    StateError,
    TransitionError,
    ValidationError,
    VerificationError,
)
from multisig_escrow.core.terms import ConfirmationPolicy
from multisig_escrow.evm import SafeFundingEvidence
from multisig_escrow.fsm import EscrowRecord, Fund, SettlementAction, apply
from multisig_escrow.fsm.tokens import _issue_funding
from multisig_escrow.monero import (
    MoneroAdapter,
    MoneroAddress,
    MoneroEscrow,
    MoneroFeePolicy,
    MoneroFundingMode,
    MoneroNetwork,
    MoneroOutput,
    MoneroOutputBinding,
    MoneroOxideVerifier,
    MoneroPayout,
    MoneroRefundMode,
    MoneroReleaseParams,
    MoneroRingContext,
    MoneroSettlementPlan,
    MoneroSignedOutput,
    MoneroUnlockUnit,
    MoneroViewKeyPolicy,
)
from multisig_escrow.monero.facade import _core_terms
from multisig_escrow.store import MemoryStore
from tests import test_facade_bitcoin as btc
from tests import test_facade_evm as evm
from tests.test_monero_crypto import _fake_ring, _FakeVerifier, _vector
from tests.test_monero_foundation import (
    _address,
    _evidence,
    _funding_context,
    _FundingVerifier,
    _key_image,
    _signed_setup,
    _terms,
)

_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def oxide_binary() -> str:
    cargo_bin = shutil.which("cargo")
    if cargo_bin is None:
        pytest.skip("cargo unavailable")
    manifest = _ROOT / "tools" / "monero_oxide_verify" / "Cargo.toml"
    result = subprocess.run(
        [cargo_bin, "build", "--release", "--manifest-path", str(manifest)],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if result.returncode != 0:
        pytest.skip("monero-oxide verifier unavailable")
    return str(manifest.parent / "target" / "release" / "monero_oxide_verify")


def test_monero_final_raw_outputs_are_bound(oxide_binary: str) -> None:
    terms = _terms(
        amount=3_000_000_000,
        fee_policy=MoneroFeePolicy(0, 3_000_000_000),
    )
    signed, ring = _vector()
    verifier = MoneroOxideVerifier(oxide_binary)
    raw_evidence = verifier.verify(signed, ring)
    images = tuple(
        replace(item, unsigned_tx_hash=b"\x40" * 32) for item in signed.key_images
    )
    change_payout = MoneroPayout(terms.multisig.address, 0, 0)
    plan = MoneroSettlementPlan(
        b"\x40" * 32,
        (
            MoneroOutput(terms.seller_payout, terms.amount - signed.fee - 1),
            MoneroOutput(change_payout, 1),
        ),
        signed.fee,
        0,
        images,
        ring.context_hash,
        raw_evidence.outputs,
    )
    signed = replace(
        signed,
        key_images=images,
        outputs=(
            MoneroSignedOutput(
                terms.seller_payout,
                terms.amount - signed.fee - 1,
                raw_evidence.outputs[0].output_key,
                raw_evidence.outputs[0].commitment,
            ),
            MoneroSignedOutput(
                change_payout,
                1,
                raw_evidence.outputs[1].output_key,
                raw_evidence.outputs[1].commitment,
            ),
        ),
    )
    adapter = MoneroAdapter()
    adapter.verify_signed_tx_set_crypto(terms, plan, signed, ring, verifier)

    wrong = MoneroOutputBinding(b"\x99" * 32, b"\x98" * 32)
    tampered_plan = replace(
        plan,
        output_bindings=(wrong, plan.output_bindings[1]),
    )
    tampered_signed = replace(
        signed,
        outputs=(
            replace(
                signed.outputs[0],
                output_key=wrong.output_key,
                commitment=wrong.commitment,
            ),
            signed.outputs[1],
        ),
    )
    with pytest.raises(VerificationError):
        adapter.verify_signed_tx_set_crypto(
            terms,
            tampered_plan,
            tampered_signed,
            ring,
            verifier,
        )


def test_monero_key_image_is_bound_to_funding() -> None:
    terms = _terms()
    escrow = MoneroEscrow.create(terms, store=MemoryStore(), clock=btc.ManualClock())
    escrow.fund(_evidence(), _funding_context(), verifier=_FundingVerifier())
    wrong_output = replace(
        _key_image(8),
        txid=b"\x99" * 32,
        output_index=7,
        unsigned_tx_hash=b"\x40" * 32,
    )
    with pytest.raises((SettlementError, VerificationError, ValidationError)):
        escrow.propose_release(
            SignerId("buyer"),
            MoneroReleaseParams(
                (wrong_output,),
                10,
                b"\x01" * 32,
                b"\x40" * 32,
            ),
        )


def test_monero_ring_context_is_bound() -> None:
    terms, plan, signed, _output = _signed_setup()
    ring = _fake_ring()
    other = MoneroRingContext(
        ChainTip(999, b"\x77" * 32, ring.tip.timestamp + timedelta(hours=1)),
        ring.ring_members,
        ring.output_commitments,
        ring.unlock_height,
        ring.ring_commitments,
    )
    assert other.context_hash != plan.ring_context_hash
    with pytest.raises((SettlementError, VerificationError)):
        MoneroAdapter().verify_signed_tx_set_crypto(
            terms,
            plan,
            signed,
            other,
            _FakeVerifier(),
        )


def test_monero_view_key_policy_is_enforced() -> None:
    terms = _terms(
        view_key_policy=MoneroViewKeyPolicy((), transaction_proof_required=True)
    )
    evidence = _evidence(
        mode=MoneroFundingMode.ATTESTED_SCAN,
        attestation=b"\x99" * 64,
    )
    with pytest.raises((VerificationError, ValidationError)):
        MoneroAdapter().verify_funding(
            terms,
            evidence,
            _funding_context(),
            verifier=_FundingVerifier(),
        )


def test_monero_funding_requires_a_verifier() -> None:
    terms = _terms()
    evidence = _evidence(proof=b"\x00" * 64)
    with pytest.raises((VerificationError, ValidationError)):
        MoneroAdapter().verify_funding(
            terms,
            evidence,
            _funding_context(),
        )


def test_evm_requires_fresh_context() -> None:
    _clock, escrow, _store = evm.create()
    evidence = SafeFundingEvidence(
        escrow.terms.chain.safe.address,
        1,
        escrow.terms.asset,
        b"\x22" * 32,
        escrow.terms.amount,
        1,
        10,
    )
    assert escrow.capabilities.requires_fresh_context is True
    with pytest.raises(FreshnessError):
        escrow.fund(evidence)


def test_monero_load_binds_terms() -> None:
    terms_a = _terms()
    terms_b = _terms(
        seller_payout=replace(
            terms_a.seller_payout,
            address=_address("8" + "C" * 94, MoneroNetwork.MAINNET),
        )
    )
    now = btc.ManualClock().now()
    core = _core_terms(
        terms_a,
        EscrowId.generate(),
        now + timedelta(days=1),
        now + timedelta(days=30),
        ConfirmationPolicy(1, 1),
        now,
    )
    forged = replace(
        core,
        metadata_hash=terms_b.terms_hash,
        adapter_id="bitcoin",
    )
    record = EscrowRecord.new(forged, now)
    store = MemoryStore()
    store.save(record, 0)
    with pytest.raises(StateError):
        MoneroEscrow.load(forged.escrow_id, terms_b, store, btc.ManualClock())


def test_monero_address_validation_rejects_invalid_addresses() -> None:
    with pytest.raises(ValidationError):
        MoneroAddress(
            MoneroNetwork.MAINNET,
            b"\x11" * 32,
            b"\x22" * 32,
            "1" * 95,
        )


def test_monero_plan_rejects_extra_output() -> None:
    terms = _terms()
    image = replace(_key_image(8), unsigned_tx_hash=b"\x40" * 32)
    plan = MoneroSettlementPlan(
        b"\x40" * 32,
        (
            MoneroOutput(terms.seller_payout, terms.amount),
            MoneroOutput(MoneroPayout(_address("8" + "D" * 94), 0, 0), 1),
        ),
        10,
        0,
        (image,),
        b"\x01" * 32,
    )
    with pytest.raises(SettlementError):
        MoneroAdapter().validate_settlement_plan(
            terms,
            plan,
            SettlementAction.RELEASE,
            EscrowId.generate(),
        )


def test_monero_has_verified_settlement_boundary() -> None:
    assert hasattr(MoneroAdapter(), "verify_settlement")


def test_cross_chain_token_is_rejected() -> None:
    clock, _wallet, btc_escrow, _store, _target, _evidence, _utxo = btc.setup()
    evm_draft = evm.create()[1].record
    btc_terms = btc_escrow.terms
    token = _issue_funding(
        escrow_id=btc_terms.escrow_id,
        terms_hash=btc_terms.terms_hash,
        target_hash=b"\x01" * 32,
        txid=b"\x02" * 32,
        output_index=0,
        amount=btc_terms.amount,
        confirmations=1,
        block_height=1,
        evidence_hash=b"\x03" * 32,
        terms=btc_terms,
    )
    with pytest.raises(TransitionError):
        apply(evm_draft, Fund(token), clock.now())


def test_pre_signed_refund_unlock_unit_is_validated() -> None:
    with pytest.raises(ValidationError):
        _terms(
            refund_mode=MoneroRefundMode.PRE_SIGNED_UNLOCK,
            unlock_time=500_000_000,
            unlock_unit=MoneroUnlockUnit.BLOCK,
        )
    with pytest.raises(ValidationError):
        _terms(
            refund_mode=MoneroRefundMode.PRE_SIGNED_UNLOCK,
            unlock_time=100,
            unlock_unit=None,
        )
    assert _terms(
        refund_mode=MoneroRefundMode.PRE_SIGNED_UNLOCK,
        unlock_time=100,
        unlock_unit=MoneroUnlockUnit.BLOCK,
    ).unlock_unit is MoneroUnlockUnit.BLOCK
    assert _terms(
        refund_mode=MoneroRefundMode.PRE_SIGNED_UNLOCK,
        unlock_time=500_000_000,
        unlock_unit=MoneroUnlockUnit.TIMESTAMP,
    ).unlock_unit is MoneroUnlockUnit.TIMESTAMP
