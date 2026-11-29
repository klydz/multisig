from __future__ import annotations

import random
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier

import pytest

from multisig_escrow import (
    BroadcastEvidence,
    Escrow,
    EscrowError,
    SettlementAction,
    SettlementError,
    SignatureError,
    SignerId,
    StateError,
    Status,
)
from multisig_escrow.bitcoin import (
    BitcoinEscrow,
    BtcRefundParams,
    BtcReleaseParams,
    PsbtApproval,
)
from multisig_escrow.facade import BitcoinAdapter, _ApprovalProof
from multisig_escrow.fsm import check
from multisig_escrow.store import StoreConflictError
from tests import test_facade_bitcoin as btc


def ready_escrow():
    clock, wallet, escrow, store, target, utxo = btc.funded()
    proposal = escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    first = btc.sign(proposal.plan.psbt_base64, wallet.roots[0])
    second = btc.sign(proposal.plan.psbt_base64, wallet.roots[1])
    escrow.approve(PsbtApproval(first))
    escrow.approve(PsbtApproval(second))
    return clock, wallet, escrow, store, target, utxo, proposal


class FinalFault(BitcoinAdapter):
    def __init__(self, field: str, value: object) -> None:
        self.field = field
        self.value = value

    def finalize(self, plan, approvals, payloads, terms):
        final = super().finalize(plan, approvals, payloads, terms)
        return replace(final, **{self.field: self.value})


class BroadcastFault(BitcoinAdapter):
    def verify_broadcast(self, plan, evidence, terms):
        proof = super().verify_broadcast(plan, evidence, terms)
        return replace(proof, payload_hash=b"\x00" * 32)


class ApprovalFault(BitcoinAdapter):
    def verify_approval(self, plan, approval, terms):
        return (_ApprovalProof(SignerId("ghost"), b"\x00" * 32),)


def test_facade_rejects_adapter_finalize_drift() -> None:
    for field, value in (
        ("payload_hash", b"\x00" * 32),
        ("action", SettlementAction.REFUND),
        ("txid", b"\x00" * 32),
    ):
        clock, wallet, escrow, store, target, utxo, proposal = ready_escrow()
        escrow._adapter = FinalFault(field, value)
        with pytest.raises(SettlementError):
            escrow.finalize()


def test_facade_rejects_broadcast_drift() -> None:
    clock, wallet, escrow, store, target, utxo, proposal = ready_escrow()
    final = escrow.finalize()
    escrow._adapter = BroadcastFault()
    with pytest.raises(SettlementError):
        escrow.mark_broadcast(
            BroadcastEvidence(final.txid, final.payload_hash, final.raw_tx)
        )
    assert escrow.status.value == "release_ready"
    assert store.load(escrow.terms.escrow_id) == escrow.record


def test_facade_rejects_unapproved_proof() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    proposal = escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    before = escrow.record
    escrow._adapter = ApprovalFault()
    with pytest.raises(SignatureError):
        escrow.approve(PsbtApproval(proposal.plan.psbt_base64))
    assert escrow.record is before


def test_long_random_facade_sequence() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    escrow_id = escrow.terms.escrow_id
    rng = random.Random(13)  # noqa: S311
    proposal = None
    final = None
    actions = (
        "propose_release",
        "propose_refund",
        "approve0",
        "approve1",
        "abandon",
        "finalize",
        "broadcast",
        "confirm",
        "dispute",
        "expire",
        "cancel",
        "advance",
        "noop",
    )
    for _ in range(150):
        action = rng.choice(actions)
        before = escrow.record
        try:
            if action == "propose_release":
                proposal = escrow.propose_release(
                    SignerId("buyer"), BtcReleaseParams((utxo,), 1500)
                )
                final = None
            elif action == "propose_refund":
                proposal = escrow.propose_refund(
                    SignerId("buyer"), BtcRefundParams((utxo,), 1500)
                )
                final = None
            elif action in ("approve0", "approve1"):
                if proposal is not None:
                    root = wallet.roots[0 if action == "approve0" else 1]
                    escrow.approve(PsbtApproval(btc.sign(proposal.plan.psbt_base64, root)))
            elif action == "abandon":
                escrow.abandon(SignerId("buyer"))
                proposal = None
                final = None
            elif action == "finalize":
                if proposal is not None:
                    final = escrow.finalize()
            elif action == "broadcast":
                current = escrow.record.proposal
                evidence = (
                    BroadcastEvidence(
                        final.txid,
                        final.payload_hash,
                        final.raw_tx,
                    )
                    if final is not None and current is not None
                    else BroadcastEvidence(b"\x00" * 32, b"\x00" * 32)
                )
                escrow.mark_broadcast(evidence)
            elif action == "confirm":
                broadcast = escrow.record.broadcast
                escrow.confirm(
                    b"\x00" * 32 if broadcast is None else broadcast.txid,
                    1,
                )
            elif action == "dispute":
                escrow.open_dispute(SignerId("buyer"), b"\x44" * 32)
            elif action == "expire":
                escrow.expire()
            elif action == "cancel":
                escrow.cancel(SignerId("buyer"))
            elif action == "advance":
                clock.advance(hours=1)
        except EscrowError:
            assert escrow.record is before
        check(escrow.record)
        assert store.load(escrow_id) == escrow.record

    loaded = BitcoinEscrow.load(escrow_id, store=store, clock=clock)
    assert loaded.record == escrow.record
    assert loaded.status is escrow.status


def test_facade_store_without_payloads() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    proposal = escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))

    class BareStore:
        def load(self, escrow_id):
            return store.load(escrow_id)

        def save(self, record, expected_revision):
            store.save(record, expected_revision)

    bare = BareStore()
    local = Escrow(escrow.record, BitcoinAdapter(), bare, clock)
    local.approve(
        PsbtApproval(btc.sign(proposal.plan.psbt_base64, wallet.roots[0]))
    )
    assert local.status is Status.RELEASE_PENDING
    local = Escrow(local.record, BitcoinAdapter(), bare, clock)
    local.approve(
        PsbtApproval(btc.sign(proposal.plan.psbt_base64, wallet.roots[1]))
    )
    assert local.status is Status.RELEASE_READY
    with pytest.raises(SettlementError):
        local.finalize()


def test_facade_finalize_without_proposal() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    record = replace(escrow.record, status=Status.RELEASE_READY, proposal=None)
    local = Escrow(record, BitcoinAdapter(), store, clock)
    with pytest.raises(StateError):
        local.finalize()


def test_concurrent_proposals_and_approvals() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    escrow_id = escrow.terms.escrow_id
    barrier = Barrier(2)

    def propose() -> str:
        barrier.wait()
        local = BitcoinEscrow.load(escrow_id, store=store, clock=clock)
        try:
            local.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
        except StoreConflictError:
            return "conflict"
        return "ok"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = sorted(pool.map(lambda _: propose(), range(2)))
    assert results == ["conflict", "ok"]
    assert store.load(escrow_id).proposal is not None

    barrier = Barrier(2)

    def approve(root) -> str:
        barrier.wait()
        local = BitcoinEscrow.load(escrow_id, store=store, clock=clock)
        proposal = local.record.proposal
        assert proposal is not None
        try:
            local.approve(
                PsbtApproval(btc.sign(proposal.chain_payload.psbt_base64, root))
            )
        except StoreConflictError:
            return "conflict"
        return "ok"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = sorted(pool.map(approve, wallet.roots[:2]))
    assert results == ["conflict", "ok"]

    local = BitcoinEscrow.load(escrow_id, store=store, clock=clock)
    proposal = local.record.proposal
    assert proposal is not None
    approved = {item.signer_id.value for item in local.record.approvals}
    missing = 1 if "buyer" in approved else 0
    local.approve(
        PsbtApproval(
            btc.sign(proposal.chain_payload.psbt_base64, wallet.roots[missing])
        )
    )
    assert local.status.value == "release_ready"
    assert local.finalize().raw_tx is not None
