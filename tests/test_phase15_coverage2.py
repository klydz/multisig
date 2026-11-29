from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from multisig_escrow import (
    BroadcastEvidence,
    QuorumPolicy,
    SettlementAction,
    SignatureError,
    SignerId,
    StateError,
    Status,
    ValidationError,
    VerificationError,
)
from multisig_escrow.bitcoin import (
    BtcReleaseParams,
    verify_final_transaction,
    verify_psbt,
)
from multisig_escrow.bitcoin.finalize import finalize_psbt
from multisig_escrow.evm.verify import _outer_data, verify_safe_transfer
from multisig_escrow.facade import BitcoinAdapter, EvmAdapter, _wrapper
from multisig_escrow.fsm import EscrowRecord, check
from tests import fsm_fakes
from tests import test_facade_bitcoin as btc
from tests import test_facade_evm as evm


def _bitcoin():
    clock, wallet, escrow, store, target, utxo = btc.funded()
    proposal = escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    return clock, wallet, escrow, store, target, utxo, proposal


def test_invariant_refund_origin_and_payload_hashes() -> None:
    record = fsm_fakes.pending(action=SettlementAction.REFUND)
    assert record.proposal is not None
    broken = replace(record.proposal, origin_status=Status.DRAFT)
    with pytest.raises(StateError):
        check(replace(record, proposal=broken))
    broken = replace(record.proposal, chain_payload=SimpleNamespace(payload_hash=b"\xfe" * 32))
    with pytest.raises(StateError):
        check(replace(record, proposal=broken))
    broken = replace(record.proposal, chain_payload=SimpleNamespace(signing_hash=b"\xfe" * 32))
    with pytest.raises(StateError):
        check(replace(record, proposal=broken))
    broken = replace(record.proposal, proposer_id=SignerId("seller"))
    # seller is not in the default recovery/refund policy only if customized;
    # default policies include all signers, so use a policy-excluded proposal.
    policy = QuorumPolicy(2, (SignerId("buyer"), SignerId("seller")))
    broken = replace(record.proposal, policy=policy, proposer_id=SignerId("arbiter"))
    with pytest.raises(StateError):
        check(replace(record, proposal=broken))


def test_invariant_signature_duplicate() -> None:
    record = fsm_fakes.ready()
    assert record.proposal is not None
    assert record.approvals
    first = record.approvals[0]
    second = replace(first, signer_id=SignerId("seller"))
    with pytest.raises(StateError):
        check(replace(record, approvals=(first, second)))


def test_invariant_terminal_settlement_quorum_and_arbiter() -> None:
    record = fsm_fakes.released()
    assert record.settlement is not None
    broken = replace(record.settlement, approver_ids=())
    with pytest.raises(StateError):
        check(replace(record, settlement=broken))
    disputed = replace(
        record.settlement,
        origin_status=Status.DISPUTED,
        approver_ids=(SignerId("buyer"), SignerId("seller")),
    )
    with pytest.raises(StateError):
        check(replace(record, settlement=disputed))


def test_finalize_policy_branches() -> None:
    clock, wallet, escrow, store, target, utxo, proposal = _bitcoin()
    ids = frozenset((SignerId("buyer"), SignerId("seller")))
    signed = btc.sign(proposal.plan.psbt_base64, wallet.roots[0])
    with pytest.raises(VerificationError):
        verify_psbt(
            signed,
            proposal.plan.chain_payload,
            required_approvers=frozenset((SignerId("ghost"),)),
            approver_threshold=1,
        )
    with pytest.raises(VerificationError):
        verify_psbt(
            signed,
            proposal.plan.chain_payload,
            required_approvers=ids,
            approver_threshold=0,
        )
    with pytest.raises(VerificationError):
        finalize_psbt(
            proposal.plan.chain_payload,
            signed,
            required_approvers=ids,
            approver_threshold=0,
        )


def test_final_transaction_policy_branches() -> None:
    clock, wallet, escrow, store, target, utxo, proposal, final = btc.released()
    plan = proposal.plan.chain_payload
    ids = frozenset((SignerId("buyer"), SignerId("seller")))
    with pytest.raises(VerificationError):
        verify_final_transaction(
            final.raw_tx,
            plan,
            required_approvers=ids,
            approver_threshold=0,
        )
    with pytest.raises(VerificationError):
        verify_final_transaction(
            final.raw_tx,
            plan,
            required_approvers=frozenset((SignerId("ghost"),)),
            approver_threshold=1,
        )
    with pytest.raises(SignatureError):
        verify_final_transaction(
            final.raw_tx,
            plan,
            required_approvers=ids,
            approver_threshold=2,
            arbiter_required=True,
            arbiter_ids=frozenset((SignerId("arbiter"),)),
        )


def test_evm_transfer_policy_and_raw_parser() -> None:
    clock, ev, store, proposal = evm.ready()
    final = ev.finalize()
    plan = proposal.plan.chain_payload
    owners = ev.terms.chain.safe.owners
    with pytest.raises(VerificationError):
        verify_safe_transfer(
            plan,
            final.calldata,
            final.calldata and (),
            required_owners=frozenset(owners),
            approver_threshold=0,
        )
    with pytest.raises(SignatureError):
        verify_safe_transfer(
            plan,
            final.calldata,
            final.calldata and (),
            required_owners=frozenset((owners[0],)),
            approver_threshold=1,
        )
    result = verify_safe_transfer(
        plan,
        final.calldata,
        final.calldata and (),
        required_owners=frozenset(owners),
        approver_threshold=2,
        arbiter_required=True,
        arbiter_owners=frozenset((owners[2],)),
    )
    assert result.policy_quorum is False
    for raw in (b"", b"\xc1\x00", b"\xb8", b"\xf8", b"\x01\xc1\x00"):
        with pytest.raises(VerificationError):
            _outer_data(raw)


def test_facade_evm_finalize_and_broadcast_faults() -> None:
    clock, ev, store, proposal = evm.ready()
    final = ev.finalize()
    wrapper = _wrapper(ev.record.proposal)
    with pytest.raises(VerificationError):
        EvmAdapter().verify_broadcast(
            wrapper,
            BroadcastEvidence(
                b"\x33" * 32,
                final.payload_hash,
                safe_execution_log=b"\x00" * 96,
            ),
            ev.terms,
        )
    with pytest.raises(VerificationError):
        EvmAdapter().verify_broadcast(
            wrapper,
            BroadcastEvidence(
                b"\x33" * 32,
                final.payload_hash,
                safe_execution_log=final.payload_hash,
            ),
            ev.terms,
        )


def test_serialize_malformed_hex_and_nested() -> None:
    clock, wallet, escrow, store, target, utxo, proposal = _bitcoin()
    data = json.loads(escrow.record.to_json())
    data["terms_hash"] = "zz" * 32
    with pytest.raises(ValidationError):
        EscrowRecord.from_json(json.dumps(data), BitcoinAdapter())
    data = json.loads(escrow.record.to_json())
    data["funding"]["block_height"] = -1
    with pytest.raises(ValidationError):
        EscrowRecord.from_json(json.dumps(data), BitcoinAdapter())
    data = json.loads(escrow.record.to_json())
    data["proposal"]["chain_payload"]["tx"] = "zz"
    with pytest.raises(ValidationError):
        EscrowRecord.from_json(json.dumps(data), BitcoinAdapter())
    data = json.loads(escrow.record.to_json())
    data["proposal"]["chain_payload"]["required_approvers"] = 1
    with pytest.raises(ValidationError):
        EscrowRecord.from_json(json.dumps(data), BitcoinAdapter())
    data = json.loads(escrow.record.to_json())
    data["proposal"]["chain_payload"]["psbt"] = "bad"
    with pytest.raises(ValidationError):
        EscrowRecord.from_json(json.dumps(data), BitcoinAdapter())
