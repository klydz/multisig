from __future__ import annotations

from dataclasses import replace

import pytest

from multisig_escrow.core import (
    DisputePolicy,
    EscrowId,
    ProposalId,
    SignerId,
    StateError,
    TransitionError,
    ValidationError,
    VerificationError,
)
from multisig_escrow.fsm import (
    Approve,
    Confirm,
    EscrowRecord,
    SettlementAction,
    SettlementPath,
)
from multisig_escrow.fsm.events import Abandon
from multisig_escrow.fsm.machine import (
    _abandon,
    _approve,
    _broadcast,
    _confirm,
    _policy,
)
from multisig_escrow.fsm.record import FundingRecord
from multisig_escrow.fsm.tokens import (
    VerifiedFunding,
    _issue,
    _issue_approval,
    _issue_funding,
)
from tests import fsm_fakes


def _token():
    record = fsm_fakes.pending()
    assert record.proposal is not None
    return _issue_approval(
        escrow_id=record.terms.escrow_id,
        terms_hash=record.terms_hash,
        proposal_id=record.proposal.proposal_id,
        signer_id=SignerId("buyer"),
        payload_hash=record.proposal.payload_hash,
        signature_hash=b"\x55" * 32,
        terms=record.terms,
    )


def test_token_replacement_is_sealed() -> None:
    for token in (
        fsm_fakes.funding(fsm_fakes.funded(), fsm_fakes.at(1)).evidence,
        _token(),
    ):
        with pytest.raises(TypeError):
            replace(token, amount=1)


def test_issue_requires_capability_and_valid_fields() -> None:
    with pytest.raises(TypeError):
        _issue(VerifiedFunding, object(), {})  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        _issue_funding(
            escrow_id=EscrowId.generate(),
            terms_hash=b"\x01" * 32,
            target_hash=b"\x02" * 32,
            txid=b"\x03" * 32,
            output_index=0,
            amount=1,
            confirmations=1,
            block_height=-1,
            evidence_hash=b"\x04" * 32,
            chain_hash=b"\x10" * 32,
            adapter_id="test",
            adapter_version="1",
            asset_hash=b"\x11" * 32,
        )
    with pytest.raises(ValidationError):
        FundingRecord(
            target_hash=b"\x01" * 32,
            txid=b"\x02" * 32,
            output_index=0,
            amount=1,
            confirmations=1,
            block_height=-1,
            observed_at=fsm_fakes.at(1),
            evidence_hash=b"\x03" * 32,
        )
    assert FundingRecord(
        target_hash=b"\x01" * 32,
        txid=b"\x02" * 32,
        output_index=0,
        amount=1,
        confirmations=1,
        block_height=None,
        observed_at=fsm_fakes.at(1),
        evidence_hash=b"\x03" * 32,
    ).block_height is None
    assert _issue_funding(
        escrow_id=EscrowId.generate(),
        terms_hash=b"\x01" * 32,
        target_hash=b"\x02" * 32,
        txid=b"\x03" * 32,
        output_index=0,
        amount=1,
        confirmations=1,
        block_height=None,
        evidence_hash=b"\x04" * 32,
        chain_hash=b"\x10" * 32,
        adapter_id="test",
        adapter_version="1",
        asset_hash=b"\x11" * 32,
    ).block_height is None


def test_impossible_state_guards() -> None:
    record = fsm_fakes.funded()
    with pytest.raises(TransitionError):
        _policy(record, SettlementAction.REFUND, SettlementPath.TIMELOCK)

    pending = fsm_fakes.pending()
    without_proposal = replace(pending)
    object.__setattr__(without_proposal, "proposal", None)
    with pytest.raises(StateError):
        _approve(without_proposal, Approve(_token()), fsm_fakes.at(3))
    with pytest.raises(StateError):
        _abandon(without_proposal, Abandon(SignerId("buyer")), fsm_fakes.at(3))

    ready = fsm_fakes.ready()
    without_proposal = replace(ready)
    object.__setattr__(without_proposal, "proposal", None)
    with pytest.raises(StateError):
        _broadcast(without_proposal, fsm_fakes.broadcast(ready), fsm_fakes.at(5))

    broadcast = fsm_fakes.broadcast_record()
    without_broadcast = replace(broadcast)
    object.__setattr__(without_broadcast, "broadcast", None)
    with pytest.raises(StateError):
        _confirm(without_broadcast, Confirm(b"\x00" * 32, 1), fsm_fakes.at(6))


def test_token_seal_detects_every_field() -> None:
    fields = {
        "escrow_id": EscrowId.generate(),
        "terms_hash": b"\x00" * 32,
        "proposal_id": ProposalId(b"\x00" * 32),
        "signer_id": SignerId("seller"),
        "payload_hash": b"\x00" * 32,
        "signature_hash": b"\x00" * 32,
    }
    for field, value in fields.items():
        broken = _token()
        object.__setattr__(broken, field, value)
        with pytest.raises(VerificationError):
            broken.assert_valid()


def test_terms_accept_explicit_dispute_policy() -> None:
    policy = DisputePolicy(False, False, ())
    terms = fsm_fakes.make_terms(dispute_policy=policy)
    assert terms.dispute_policy == policy


def test_record_rejects_bad_timestamps() -> None:
    record = fsm_fakes.funded()
    with pytest.raises(ValidationError):
        EscrowRecord(
            terms=record.terms,
            terms_hash=record.terms_hash,
            status=record.status,
            funding=record.funding,
            dispute=None,
            proposal=None,
            approvals=(),
            broadcast=None,
            settlement=None,
            revision=0,
            created_at=fsm_fakes.at(1),
            updated_at=fsm_fakes.at(0),
        )
