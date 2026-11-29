from __future__ import annotations

import importlib.util
from dataclasses import replace

import pytest

from multisig_escrow import (
    AdapterCapabilities,
    AdapterManifest,
    ChainFamily,
    ChainTip,
    EvidenceContext,
    FinalityModel,
    OfflineSigningCapability,
    ResidualRiskDeclaration,
    Severity,
    SignerId,
    TermsError,
    TimelockModel,
    TransitionError,
    ValidationError,
    VerificationCapability,
    VerificationError,
)
from multisig_escrow.core import canonical_json, strict_loads
from multisig_escrow.facade import (
    _BITCOIN_MANIFEST,
    _EVM_MANIFEST,
    BitcoinAdapter,
    BitcoinEscrow,
    EvmAdapter,
    _wrapper,
)
from multisig_escrow.fsm import Approve, Broadcast, EscrowRecord, Fund, apply
from multisig_escrow.fsm.tokens import (
    _issue_approval,
    _issue_broadcast,
    _issue_funding,
    _issue_settlement,
    binding_for_terms,
)
from multisig_escrow.store import MemoryStore
from tests import fsm_fakes
from tests import test_facade_bitcoin as btc
from tests import test_facade_evm as evm
from tests.fakes import NOW, make_terms
from tests.test_facade_bitcoin import ManualClock


def _risk(risk_id: str = "R8") -> ResidualRiskDeclaration:
    return ResidualRiskDeclaration(
        risk_id,
        Severity.HIGH,
        "false evidence",
        "caller supplied",
        "independent verifier",
        "operator",
        ("bitcoin",),
    )


def _capabilities(**changes: object) -> AdapterCapabilities:
    values = {
        "funding": VerificationCapability.PARTIAL_OFFLINE,
        "approval": VerificationCapability.FULL_OFFLINE,
        "settlement": VerificationCapability.FULL_OFFLINE,
        "broadcast": VerificationCapability.FULL_OFFLINE,
        "offline_signing": OfflineSigningCapability.FULL,
        "detached_approvals": True,
        "requires_fresh_context": False,
        "requires_view_key_attestation": False,
        "requires_account_proof": False,
        "timelock": TimelockModel.SCRIPT,
        "finality": FinalityModel.PROBABILISTIC,
    }
    values.update(changes)
    return AdapterCapabilities(**values)  # type: ignore[arg-type]


def _manifest(**changes: object) -> AdapterManifest:
    values = {
        "adapter_id": "bitcoin",
        "adapter_version": "3.0",
        "family": ChainFamily.BITCOIN,
        "support_tier": 1,
        "audit_status": "pre_audit",
        "terms_schema": "terms.v3",
        "payload_schema": "payload.v3",
        "approval_schema": "approval.v3",
        "capabilities": _capabilities(),
        "residual_risks": (_risk(),),
    }
    values.update(changes)
    return AdapterManifest(**values)  # type: ignore[arg-type]


def test_manifest_is_machine_readable() -> None:
    manifest = _manifest()
    manifest.validate()
    data = strict_loads(canonical_json(manifest.to_canonical()))
    assert data["adapter_id"] == "bitcoin"
    assert data["capabilities"]["funding"] == "partial_offline"
    assert data["residual_risks"][0]["risk_id"] == "R8"
    assert data["residual_risks"][0]["severity"] == "high"
    assert _BITCOIN_MANIFEST.adapter_id == "bitcoin"
    assert _EVM_MANIFEST.adapter_id == "evm"
    assert BitcoinAdapter().manifest is _BITCOIN_MANIFEST
    assert EvmAdapter().capabilities is _EVM_MANIFEST.capabilities


def test_manifest_rejects_bad_conformance() -> None:
    with pytest.raises(ValidationError):
        _risk("bad")
    with pytest.raises(ValidationError):
        ResidualRiskDeclaration(
            "R1",
            "bad",  # type: ignore[arg-type]
            "summary",
            "why",
            "control",
            "owner",
            ("bitcoin",),
        )
    with pytest.raises(ValidationError):
        _capabilities(funding="bad")
    with pytest.raises(ValidationError):
        _manifest(support_tier=4)
    with pytest.raises(ValidationError):
        _manifest(family="bad")
    with pytest.raises(ValidationError):
        _manifest(capabilities=object())
    with pytest.raises(ValidationError):
        _manifest(residual_risks=(object(),))
    with pytest.raises(ValidationError):
        _manifest(residual_risks=())
    with pytest.raises(ValidationError):
        _manifest(residual_risks=(_risk(), _risk()))
    bad = _manifest(
        capabilities=_capabilities(
            funding=VerificationCapability.FULL_OFFLINE,
            requires_view_key_attestation=True,
        )
    )
    with pytest.raises(ValidationError):
        bad.validate()
    bad = _manifest(
        capabilities=_capabilities(
            settlement=VerificationCapability.FULL_OFFLINE,
            requires_account_proof=True,
        )
    )
    with pytest.raises(ValidationError):
        bad.validate()
    state_risk = ResidualRiskDeclaration(
        "R9",
        Severity.HIGH,
        "state",
        "state required",
        "reader",
        "operator",
        ("bitcoin",),
    )
    bad = _manifest(residual_risks=(state_risk,))
    assert bad.capabilities.funding is VerificationCapability.PARTIAL_OFFLINE
    full = _manifest(
        capabilities=_capabilities(
            funding=VerificationCapability.FULL_OFFLINE,
        ),
        residual_risks=(state_risk,),
    )
    with pytest.raises(ValidationError):
        full.validate()


def test_evidence_context_and_chain_tip() -> None:
    tip = ChainTip(10, b"\x01" * 32, NOW)
    context = EvidenceContext(NOW, tip, {"height": 10})
    data = strict_loads(canonical_json(context.to_canonical()))
    assert data["tip"]["height"] == 10
    assert data["data"]["height"] == 10
    with pytest.raises(ValidationError):
        ChainTip(-1, b"\x01" * 32, NOW)
    with pytest.raises(ValidationError):
        ChainTip(1, b"\x01", NOW)
    with pytest.raises(ValidationError):
        EvidenceContext(NOW, object())  # type: ignore[arg-type]


def test_terms_adapter_binding_and_hash() -> None:
    terms = make_terms()
    assert terms.adapter_id == "bitcoin"
    assert terms.adapter_version == "3.0"
    assert terms.to_canonical()["adapter_id"] == "bitcoin"
    changed = replace(terms, adapter_id="other")
    assert changed.terms_hash != terms.terms_hash
    assert BitcoinAdapter().terms_to_canonical(terms) == terms.to_canonical()
    with pytest.raises(TermsError):
        BitcoinEscrow.create(changed, store=MemoryStore(), clock=ManualClock())


def test_token_binding_fields_and_tamper() -> None:
    terms = fsm_fakes.base_terms()
    binding = binding_for_terms(terms)
    with pytest.raises(VerificationError):
        binding_for_terms(object())  # type: ignore[arg-type]
    approval = _issue_approval(
        escrow_id=terms.escrow_id,
        terms_hash=terms.terms_hash,
        proposal_id=fsm_fakes.pending().proposal.proposal_id,  # type: ignore[union-attr]
        signer_id=SignerId("buyer"),
        payload_hash=b"\x01" * 32,
        signature_hash=b"\x02" * 32,
        terms=terms,
    )
    assert approval.chain_hash == binding.chain_hash
    assert approval.asset_hash == binding.asset_hash
    assert approval.adapter_id == "bitcoin"
    assert approval.adapter_version == "3.0"
    assert approval.evidence_hash == b"\x02" * 32
    funding = _issue_funding(
        escrow_id=terms.escrow_id,
        terms_hash=terms.terms_hash,
        target_hash=b"\x03" * 32,
        txid=b"\x04" * 32,
        output_index=0,
        amount=1,
        confirmations=1,
        block_height=1,
        evidence_hash=b"\x05" * 32,
        terms=terms,
    )
    broadcast = _issue_broadcast(
        escrow_id=terms.escrow_id,
        terms_hash=terms.terms_hash,
        proposal_id=approval.proposal_id,
        payload_hash=approval.payload_hash,
        txid=b"\x06" * 32,
        raw_tx_hash=b"\x07" * 32,
        terms=terms,
    )
    settlement = _issue_settlement(
        escrow_id=terms.escrow_id,
        terms_hash=terms.terms_hash,
        proposal_id=approval.proposal_id,
        payload_hash=approval.payload_hash,
        txid=b"\x06" * 32,
        fee=0,
        terms=terms,
    )
    for token, field, value in (
        (approval, "chain_hash", b"\x00" * 32),
        (funding, "adapter_id", "evm"),
        (broadcast, "asset_hash", b"\x00" * 32),
        (settlement, "evidence_hash", b"\x00" * 32),
    ):
        source = token
        cloned = object.__new__(type(source))
        for name in source.__dataclass_fields__:  # type: ignore[attr-defined]
            object.__setattr__(cloned, name, getattr(source, name))
        object.__setattr__(cloned, field, value)
        with pytest.raises(VerificationError):
            cloned.assert_valid()


def test_fsm_rejects_unbound_tokens() -> None:
    draft = EscrowRecord.new(fsm_fakes.base_terms(), fsm_fakes.at(0))
    funding = _issue_funding(
        escrow_id=draft.terms.escrow_id,
        terms_hash=draft.terms_hash,
        target_hash=b"\x01" * 32,
        txid=b"\x02" * 32,
        output_index=0,
        amount=draft.terms.amount,
        confirmations=draft.terms.confirmation_policy.funding_confirmations,
        block_height=1,
        evidence_hash=b"\x03" * 32,
    )
    with pytest.raises(TransitionError):
        apply(draft, Fund(funding), fsm_fakes.at(1))

    pending = fsm_fakes.pending()
    assert pending.proposal is not None
    approval = _issue_approval(
        escrow_id=pending.terms.escrow_id,
        terms_hash=pending.terms_hash,
        proposal_id=pending.proposal.proposal_id,
        signer_id=SignerId("buyer"),
        payload_hash=pending.proposal.payload_hash,
        signature_hash=b"\x04" * 32,
    )
    with pytest.raises(TransitionError):
        apply(pending, Approve(approval), fsm_fakes.at(3))

    ready = fsm_fakes.ready()
    assert ready.proposal is not None
    txid = ready.proposal.expected_txid or b"\x05" * 32
    broadcast = _issue_broadcast(
        escrow_id=ready.terms.escrow_id,
        terms_hash=ready.terms_hash,
        proposal_id=ready.proposal.proposal_id,
        payload_hash=ready.proposal.payload_hash,
        txid=txid,
        raw_tx_hash=b"\x06" * 32,
    )
    with pytest.raises(TransitionError):
        apply(ready, Broadcast(broadcast), fsm_fakes.at(5))


def test_context_is_accepted_by_facade() -> None:
    clock, wallet, escrow, store, target, evidence, utxo = btc.setup()
    now = clock.now()
    context = EvidenceContext(now, ChainTip(1, b"\x01" * 32, now), {"source": "test"})
    escrow.fund(evidence, context)
    assert escrow.status.value == "funded"


def test_settlement_tokens_are_bound() -> None:
    clock, wallet, escrow, store, target, utxo, proposal, final = btc.released()
    assert escrow.record.proposal is not None
    token = BitcoinAdapter().verify_settlement(
        _wrapper(escrow.record.proposal),
        final,
        escrow.terms,
    )
    token.assert_valid()
    escrow.verify_settlement(final).assert_valid()
    binding = binding_for_terms(escrow.terms)
    assert token.chain_hash == binding.chain_hash
    assert token.asset_hash == binding.asset_hash
    assert token.adapter_id == "bitcoin"

    clock, ev, store, proposal = evm.ready()
    final = ev.finalize()
    assert ev.record.proposal is not None
    token = EvmAdapter().verify_settlement(
        _wrapper(ev.record.proposal),
        final,
        ev.terms,
    )
    token.assert_valid()
    assert token.adapter_id == "evm"
    ev.verify_settlement(final).assert_valid()


def test_summary_exposes_adapter_declarations() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    summary = escrow.summary()
    assert summary.adapter_id == "bitcoin"
    assert summary.adapter_version == "3.0"
    assert summary.capabilities is not None
    assert "R8" in summary.residual_risk_ids
    assert escrow.manifest.family is ChainFamily.BITCOIN


def test_supported_chain_adapters_are_present() -> None:
    assert importlib.util.find_spec("multisig_escrow.bitcoin") is not None
    assert importlib.util.find_spec("multisig_escrow.evm") is not None
    assert importlib.util.find_spec("multisig_escrow.monero") is not None


def test_chain_scope_is_locked() -> None:
    assert set(ChainFamily) == {
        ChainFamily.BITCOIN,
        ChainFamily.EVM,
        ChainFamily.MONERO,
    }
    assert set(FinalityModel) == {
        FinalityModel.PROBABILISTIC,
        FinalityModel.DETERMINISTIC,
        FinalityModel.OPTIMISTIC,
    }
    assert set(TimelockModel) == {
        TimelockModel.NONE,
        TimelockModel.SCRIPT,
        TimelockModel.TX_UNLOCK_TIME,
    }
