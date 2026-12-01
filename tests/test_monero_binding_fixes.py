from __future__ import annotations

from dataclasses import fields, replace
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest

from multisig_escrow.core import EscrowId, ProposalId, SignerId
from multisig_escrow.core.errors import (
    DependencyError,
    SettlementError,
    StateError,
    ValidationError,
    VerificationError,
)
from multisig_escrow.core.terms import ConfirmationPolicy
from multisig_escrow.fsm import EscrowRecord
from multisig_escrow.monero import (
    MoneroAdapter,
    MoneroAddress,
    MoneroChain,
    MoneroCryptoEvidence,
    MoneroEscrow,
    MoneroFundingMode,
    MoneroNetwork,
    MoneroOutput,
    MoneroOutputBinding,
    MoneroOxideVerifier,
    MoneroPayout,
    MoneroRefundMode,
    MoneroRefundParams,
    MoneroReleaseParams,
    MoneroSettlementPlan,
    MoneroUnlockUnit,
    MoneroViewKeyPolicy,
)
from multisig_escrow.monero.facade import _check_key_image_funding, _core_terms, _FacadePayout
from multisig_escrow.store import MemoryStore
from tests import test_facade_bitcoin as btc
from tests.test_monero_crypto import _fake_ring, _FakeVerifier
from tests.test_monero_foundation import (
    _address,
    _evidence,
    _funding_context,
    _FundingVerifier,
    _key_image,
    _signed_setup,
    _terms,
)


class _Timelock:
    def to_canonical(self) -> dict[str, object]:
        return {"kind": "test"}


class _OtherAsset:
    symbol = "NOT-XMR"
    decimals = 12

    def validate_amount(self, amount: int) -> None:
        return None

    def to_canonical(self) -> dict[str, object]:
        return {"symbol": self.symbol, "decimals": self.decimals}


def _record_and_core() -> tuple[Any, EscrowRecord, Any]:
    terms = _terms()
    now = btc.ManualClock().now()
    core = _core_terms(
        terms,
        EscrowId.generate(),
        now + timedelta(days=1),
        now + timedelta(days=30),
        ConfirmationPolicy(1, 1),
        now,
    )
    return terms, EscrowRecord.new(core, now), core


def _mutate(core: Any, **changes: object) -> Any:
    clone = object.__new__(type(core))
    for item in fields(core):
        object.__setattr__(
            clone,
            item.name,
            changes.get(item.name, getattr(core, item.name)),
        )
    return clone


def _with_core(record: EscrowRecord, core: Any) -> EscrowRecord:
    clone = object.__new__(type(record))
    for item in fields(record):
        if item.name == "terms":
            value = core
        elif item.name == "terms_hash":
            value = core.terms_hash
        else:
            value = getattr(record, item.name)
        object.__setattr__(clone, item.name, value)
    return clone


def _other_payout(terms: Any, marker: str) -> MoneroPayout:
    return MoneroPayout(_address(marker + "Z" * 94, terms.chain.network), 0, 0)


def test_monero_record_binding_rejects_each_mismatch() -> None:
    terms, record, core = _record_and_core()
    buyer = terms.buyer_payout
    seller = terms.seller_payout
    cases = [
        _mutate(core, metadata_hash=None),
        _mutate(core, adapter_id="bitcoin"),
        _mutate(core, adapter_version="9.0"),
        _mutate(core, chain=MoneroChain(MoneroNetwork.TESTNET, b"\xbb" * 32)),
        _mutate(core, asset=_OtherAsset()),
        _mutate(core, amount=terms.amount + 1),
        _mutate(core, threshold=3),
        _mutate(
            core,
            signers=(replace(core.signers[0], signer_id=SignerId("other")),) + core.signers[1:],
        ),
        _mutate(core, release_policy=replace(core.release_policy, threshold=3)),
        _mutate(
            core,
            release_policy=replace(
                core.release_policy,
                allowed=(SignerId("buyer"), SignerId("seller")),
            ),
        ),
        _mutate(core, dispute_policy=_mutate(core.dispute_policy, enabled=False)),
        _mutate(
            core,
            dispute_policy=_mutate(
                core.dispute_policy,
                arbiter_ids=(SignerId("buyer"),),
            ),
        ),
        _mutate(
            core,
            buyer_payout=_FacadePayout(
                _other_payout(terms, "8"),
                terms.chain,
            ),
        ),
        _mutate(
            core,
            seller_payout=_FacadePayout(
                _other_payout(terms, "9"),
                terms.chain,
            ),
        ),
        _mutate(core, fee_policy=replace(core.fee_policy, min_fee=0)),
        _mutate(core, overfunding_tolerance=1),
        _mutate(core, timelock=_Timelock()),
    ]
    assert buyer != seller
    for changed in cases:
        with pytest.raises(StateError):
            MoneroEscrow(
                _with_core(record, changed),
                terms,
                MemoryStore(),
                btc.ManualClock(),
            )


def test_monero_settlement_output_binding_validation() -> None:
    terms = _terms()
    image = _key_image(8)
    output = MoneroOutput(terms.seller_payout, terms.amount)
    binding = MoneroOutputBinding(b"\x01" * 32, b"\x02" * 32)
    with pytest.raises(ValidationError):
        MoneroSettlementPlan(
            b"\x01" * 32,
            (output,),
            1,
            0,
            (image,),
            b"\x02" * 32,
            (object(),),  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError):
        MoneroSettlementPlan(
            b"\x01" * 32,
            (output,),
            1,
            0,
            (image,),
            b"\x02" * 32,
            (binding, binding),
        )
    with pytest.raises(ValidationError):
        MoneroReleaseParams(
            (image,),
            1,
            b"\x01" * 32,
            b"\x02" * 32,
            output_bindings=(object(),),  # type: ignore[arg-type]
        )


def test_monero_signed_output_binding_is_checked() -> None:
    terms, plan, signed, _output = _signed_setup()
    ring = _fake_ring()
    plan = replace(plan, ring_context_hash=ring.context_hash)
    adapter = MoneroAdapter()
    with pytest.raises(SettlementError):
        adapter.verify_signed_tx_set(
            terms,
            plan,
            replace(
                signed,
                outputs=(
                    replace(signed.outputs[0], output_key=b"\x30" * 32),
                ),
            ),
        )
    with pytest.raises(SettlementError):
        adapter.verify_signed_tx_set_crypto(
            terms,
            replace(plan, output_bindings=()),
            signed,
            ring,
            _FakeVerifier(),
        )


def test_monero_crypto_outputs_validation() -> None:
    signed = _signed_setup()[2]
    with pytest.raises(VerificationError):
        MoneroCryptoEvidence(
            "monero-oxide",
            "0.1.0",
            signed.txid,
            signed.fee,
            signed.unlock_time,
            (signed.key_images[0].key_image,),
            (object(),),  # type: ignore[arg-type]
            True,
            True,
            True,
            b"\x01" * 32,
        )


def test_monero_funding_policy_attestation_branches() -> None:
    adapter = MoneroAdapter()
    verifier = _FundingVerifier()
    terms = _terms(
        view_key_policy=MoneroViewKeyPolicy(
            (),
            transaction_proof_required=False,
            attestation_required=True,
        )
    )
    with pytest.raises(VerificationError):
        adapter.verify_funding(
            terms,
            _evidence(
                mode=MoneroFundingMode.TRANSACTION_PROOF,
                proof=b"\x01" * 64,
                attestation=None,
            ),
            _funding_context(),
            verifier=verifier,
        )
    permissive = _terms(
        view_key_policy=MoneroViewKeyPolicy(
            (SignerId("buyer"),),
            transaction_proof_required=False,
            attestation_required=False,
        )
    )
    with pytest.raises(VerificationError):
        adapter.verify_funding(
            permissive,
            _evidence(
                mode=MoneroFundingMode.ATTESTED_SCAN,
                proof=None,
                attestation=b"\x01" * 63,
            ),
            _funding_context(),
            verifier=verifier,
        )


def test_monero_proposal_requires_output_bindings() -> None:
    terms = _terms()
    escrow = MoneroEscrow.create(terms, store=MemoryStore(), clock=btc.ManualClock())
    escrow.fund(_evidence(), _funding_context(), verifier=_FundingVerifier())
    image = replace(
        _key_image(8),
        txid=b"\x02" * 32,
        output_index=0,
        unsigned_tx_hash=b"\x40" * 32,
    )
    with pytest.raises(SettlementError):
        escrow.propose_release(
            SignerId("buyer"),
            MoneroReleaseParams(
                (image,),
                10,
                b"\x01" * 32,
                b"\x40" * 32,
            ),
        )


def test_monero_load_record_checks() -> None:
    terms, record, _core = _record_and_core()
    class Store:
        def __init__(self, value: object) -> None:
            self.value = value

        def load(self, escrow_id: EscrowId) -> object:
            return self.value

        def save(self, record: EscrowRecord, expected_revision: int) -> None:
            return None

    with pytest.raises(StateError):
        MoneroEscrow.load(
            record.terms.escrow_id,
            terms,
            Store(object()),
            btc.ManualClock(),
        )
    other_terms = replace(record.terms, escrow_id=EscrowId(b"\x01" * 32))
    other_record = replace(
        record,
        terms=other_terms,
        terms_hash=other_terms.terms_hash,
    )
    with pytest.raises(StateError):
        MoneroEscrow.load(
            record.terms.escrow_id,
            terms,
            Store(other_record),
            btc.ManualClock(),
        )


def test_monero_crypto_key_image_and_output_type_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    signed = _signed_setup()[2]
    binding = MoneroOutputBinding(b"\x01" * 32, b"\x02" * 32)
    with pytest.raises((ValidationError, VerificationError)):
        MoneroCryptoEvidence(
            "monero-oxide",
            "0.1.0",
            signed.txid,
            signed.fee,
            signed.unlock_time,
            (object(),),  # type: ignore[arg-type]
            (binding,),
            True,
            True,
            True,
            b"\x01" * 32,
        )
    import hashlib
    from pathlib import Path

    binary = Path("/bin/true").read_bytes()
    monkeypatch.setenv("MONERO_OXIDE_VERIFY_BIN", "/bin/true")
    monkeypatch.setenv(
        "MONERO_OXIDE_VERIFY_SHA256",
        hashlib.sha256(binary).hexdigest(),
    )
    assert isinstance(MoneroOxideVerifier.from_env(), MoneroOxideVerifier)


def test_monero_terms_hash_and_load_metadata_checks() -> None:
    terms, record, core = _record_and_core()
    bad_hash = object.__new__(type(record))
    for item in fields(record):
        object.__setattr__(
            bad_hash,
            item.name,
            b"\x00" * 32 if item.name == "terms_hash" else getattr(record, item.name),
        )
    with pytest.raises(StateError):
        MoneroEscrow(bad_hash, terms, MemoryStore(), btc.ManualClock())
    changed_core = _mutate(core, metadata_hash=b"\x99" * 32)
    changed_record = _with_core(record, changed_core)
    class Store:
        def load(self, escrow_id: EscrowId) -> object:
            return changed_record

        def save(self, record: EscrowRecord, expected_revision: int) -> None:
            return None

    with pytest.raises(StateError):
        MoneroEscrow.load(
            record.terms.escrow_id,
            terms,
            Store(),
            btc.ManualClock(),
        )


def test_monero_refund_requires_output_bindings() -> None:
    terms = _terms()
    escrow = MoneroEscrow.create(terms, store=MemoryStore(), clock=btc.ManualClock())
    escrow.fund(_evidence(), _funding_context(), verifier=_FundingVerifier())
    image = replace(
        _key_image(8),
        txid=b"\x02" * 32,
        output_index=0,
        unsigned_tx_hash=b"\x40" * 32,
    )
    with pytest.raises(SettlementError):
        escrow.propose_refund(
            SignerId("buyer"),
            MoneroRefundParams(
                (image,),
                10,
                b"\x01" * 32,
                b"\x40" * 32,
            ),
        )


def test_monero_facade_payout_validation_and_crypto_output_count() -> None:
    terms = _terms()
    payout = _FacadePayout(
        SimpleNamespace(address=SimpleNamespace(value="")),
        terms.chain,
    )
    with pytest.raises(ValidationError):
        payout.validate()
    terms2, plan, signed, _output = _signed_setup()
    ring = _fake_ring()
    plan = replace(plan, ring_context_hash=ring.context_hash)
    class ExtraOutputVerifier(_FakeVerifier):
        def verify(self, signed_tx: Any, ring: Any) -> MoneroCryptoEvidence:
            evidence = super().verify(signed_tx, ring)
            return replace(
                evidence,
                outputs=(evidence.outputs[0], evidence.outputs[0]),
            )

    with pytest.raises(VerificationError):
        MoneroAdapter().verify_signed_tx_set_crypto(
            terms2,
            plan,
            signed,
            ring,
            ExtraOutputVerifier(),
        )


def test_monero_key_image_helper_requires_funding() -> None:
    _terms_value, record, _core = _record_and_core()
    plan = _signed_setup()[1]
    with pytest.raises(StateError):
        _check_key_image_funding(record, plan)


def test_monero_address_validation_branches() -> None:
    terms = _terms()
    address = terms.buyer_payout.address
    with pytest.raises(ValidationError):
        MoneroAddress(
            MoneroNetwork.MAINNET,
            address.public_spend_key,
            address.public_view_key,
            "z" * 95,
        )
    bad_checksum = address.value[:-1] + ("2" if address.value[-1] != "2" else "3")
    with pytest.raises(ValidationError):
        replace(address, value=bad_checksum)
    with pytest.raises(ValidationError):
        MoneroAddress(
            MoneroNetwork.MAINNET,
            address.public_spend_key,
            address.public_view_key,
            "0" * 95,
        )


def test_monero_unlock_unit_boundaries() -> None:
    with pytest.raises(ValidationError):
        _terms(
            refund_mode=MoneroRefundMode.PRE_SIGNED_UNLOCK,
            unlock_time=100,
            unlock_unit=object(),  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError):
        _terms(
            refund_mode=MoneroRefundMode.PRE_SIGNED_UNLOCK,
            unlock_time=100,
            unlock_unit=MoneroUnlockUnit.TIMESTAMP,
        )
    with pytest.raises(ValidationError):
        _terms(
            refund_mode=MoneroRefundMode.PRE_SIGNED_UNLOCK,
            unlock_time=500_000_000,
            unlock_unit=MoneroUnlockUnit.BLOCK,
        )


def test_monero_adapter_verify_settlement_type_checks() -> None:
    terms, _record, core = _record_and_core()
    plan, signed = _signed_setup()[1], _signed_setup()[2]
    ring = _fake_ring()
    plan = replace(plan, ring_context_hash=ring.context_hash)
    proposal_id = ProposalId(b"\x01" * 32)
    adapter = MoneroAdapter()
    with pytest.raises(ValidationError):
        adapter.verify_settlement(
            object(), terms, core.escrow_id, proposal_id, plan, signed, ring
        )  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        adapter.verify_settlement(
            core, object(), core.escrow_id, proposal_id, plan, signed, ring
        )  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        adapter.verify_settlement(
            core, terms, object(), proposal_id, plan, signed, ring
        )  # type: ignore[arg-type]
    with pytest.raises(SettlementError):
        adapter.verify_settlement(
            replace(core, metadata_hash=b"\x00" * 32),
            terms,
            core.escrow_id,
            proposal_id,
            plan,
            signed,
            ring,
        )
    with pytest.raises(VerificationError):
        adapter.verify_settlement(
            core,
            terms,
            core.escrow_id,
            proposal_id,
            plan,
            signed,
            ring,
        )


def test_monero_verifier_type_and_process_faults(tmp_path: Any) -> None:
    signed, ring = _signed_setup()[2], _fake_ring()
    with pytest.raises((ValidationError, VerificationError)):
        MoneroOxideVerifier("/missing").verify(object(), ring)  # type: ignore[arg-type]
    with pytest.raises((ValidationError, VerificationError)):
        MoneroOxideVerifier("/missing").verify(signed, object())  # type: ignore[arg-type]
    path = tmp_path / "verifier"
    path.write_text("not executable")
    with pytest.raises(DependencyError):
        MoneroOxideVerifier(path).verify(signed, ring)


def test_monero_known_address_vector() -> None:
    address = MoneroAddress(
        MoneroNetwork.MAINNET,
        bytes.fromhex(
            "42f18fc61586554095b0799b5c4b6f00cdeb26a93b20540d366932c6001617b7"
        ),
        bytes.fromhex(
            "5db35109fbba7d5f275fef4b9c49e0cc1c84b219ec6ff652fda54f89f7f63c88"
        ),
        "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
    )
    assert address.network is MoneroNetwork.MAINNET
