from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest
from embit.script import Script
from embit.transaction import Transaction, TransactionInput, TransactionOutput

from multisig_escrow import (
    BroadcastEvidence,
    ConfirmationPolicy,
    EscrowId,
    EscrowTerms,
    Role,
    SettlementPath,
    Signer,
    SignerId,
    Status,
)
from multisig_escrow.bitcoin import (
    BitcoinChain,
    BitcoinEscrow,
    BitcoinFeePolicy,
    BitcoinFundingEvidence,
    BitcoinNetwork,
    BtcAsset,
    BtcPayout,
    BtcRefundParams,
    BtcReleaseParams,
    BtcUtxo,
    CsvDelay,
    PsbtApproval,
    TimelockMaturity,
    TimelockRefund,
)
from multisig_escrow.core import (
    QuorumPolicy,
    RecoveryPolicy,
    SignatureError,
    StateError,
    TermsError,
    VerificationError,
)
from multisig_escrow.store import MemoryStore, StoreConflictError
from tests.bitcoin_vectors import MAIN_ADDRESS
from tests.btc_signer import make_wallet, sign


@dataclass
class ManualClock:
    time: datetime = datetime(2026, 1, 1, tzinfo=UTC)

    def now(self) -> datetime:
        return self.time

    def advance(self, **kwargs: int) -> None:
        self.time += timedelta(**kwargs)


def setup(*, timelock: bool = False, release_policy: QuorumPolicy | None = None):
    clock = ManualClock()
    wallet = make_wallet()
    payout = BtcPayout.from_address(MAIN_ADDRESS, BitcoinNetwork.MAINNET)
    ids = ("buyer", "seller", "arbiter")
    roles = (Role.BUYER, Role.SELLER, Role.ARBITER)
    signers = tuple(
        Signer(SignerId(signer_id), role, key)
        for signer_id, role, key in zip(ids, roles, wallet.policy.signers, strict=True)
    )
    lock = None
    if timelock:
        lock = TimelockRefund(
            CsvDelay.blocks(1),
            SignerId("buyer"),
            RecoveryPolicy(1, (SignerId("buyer"),)),
        )
    terms = EscrowTerms.create(
        escrow_id=EscrowId.generate(),
        chain=BitcoinChain.mainnet(),
        asset=BtcAsset(),
        amount=1_000_000,
        signers=signers,
        threshold=2,
        buyer_payout=payout,
        seller_payout=payout,
        release_policy=release_policy,
        funding_deadline=clock.now() + timedelta(days=1),
        settlement_deadline=clock.now() + timedelta(days=30),
        confirmation_policy=ConfirmationPolicy(1, 1),
        fee_policy=BitcoinFeePolicy(1000, 20_000),
        overfunding_tolerance=300_000,
        timelock=lock,
        now=clock.now(),
    )
    store = MemoryStore()
    escrow = BitcoinEscrow.create(terms, store=store, clock=clock)
    target = escrow.funding_target()
    tx = Transaction(
        version=2,
        vin=[TransactionInput(b"\x11" * 32, 0, sequence=0xFFFFFFFE)],
        vout=[TransactionOutput(1_200_000, Script(target.script_pubkey))],
    )
    raw = tx.serialize()
    txid = tx.txid()[::-1]
    evidence = BitcoinFundingEvidence(raw, txid, 0, 1_200_000, 1, 10)
    utxo = BtcUtxo(txid, 0, 1_200_000, target.script_pubkey, 1, 10)
    return clock, wallet, escrow, store, target, evidence, utxo


def funded(**kwargs):
    clock, wallet, escrow, store, target, evidence, utxo = setup(**kwargs)
    escrow.fund(evidence)
    clock.advance(hours=1)
    return clock, wallet, escrow, store, target, utxo


def released():
    clock, wallet, escrow, store, target, utxo = funded()
    proposal = escrow.propose_release(
        SignerId("buyer"),
        BtcReleaseParams((utxo,), 1500),
    )
    first = sign(proposal.plan.psbt_base64, wallet.roots[0])
    second = sign(proposal.plan.psbt_base64, wallet.roots[1])
    escrow.approve(PsbtApproval(first))
    escrow.approve(PsbtApproval(second))
    final = escrow.finalize()
    return clock, wallet, escrow, store, target, utxo, proposal, final


def test_bitcoin_release_happy_path() -> None:
    clock, wallet, escrow, store, target, utxo, proposal, final = released()
    assert escrow.status is Status.RELEASE_READY
    assert proposal.path is SettlementPath.PRIMARY
    assert proposal.plan.psbt_base64.startswith("cHNidP")
    assert proposal.summary().unsigned_txid is not None
    assert final.raw_tx is not None
    assert final.txid is not None
    assert final.fee == 1500
    assert final.raw_tx_hex == final.raw_tx.hex()
    clock.advance(hours=1)
    escrow.mark_broadcast(
        BroadcastEvidence(final.txid, final.payload_hash, final.raw_tx)
    )
    assert escrow.status is Status.RELEASE_BROADCAST
    clock.advance(hours=1)
    escrow.confirm(final.txid, 1)
    assert escrow.status is Status.RELEASED
    assert escrow.summary().revision == 6
    assert store.load(escrow.terms.escrow_id) == escrow.record


def test_bitcoin_load_and_create_conflict() -> None:
    clock, wallet, escrow, store, target, evidence, utxo = setup()
    loaded = BitcoinEscrow.load(escrow.terms.escrow_id, store=store, clock=clock)
    assert loaded.status is Status.DRAFT
    assert loaded.terms_hash == escrow.terms_hash
    assert loaded.terms == escrow.terms
    with pytest.raises(StoreConflictError):
        BitcoinEscrow.create(escrow.terms, store=store, clock=clock)


def test_bitcoin_cancel_and_dispute() -> None:
    clock, wallet, escrow, store, target, evidence, utxo = setup()
    escrow.cancel(SignerId("buyer"))
    assert escrow.status is Status.CANCELLED

    clock, wallet, escrow, store, target, utxo = funded()
    escrow.open_dispute(SignerId("buyer"), b"\x44" * 32)
    assert escrow.status is Status.DISPUTED


def test_bitcoin_expire_and_timelock_refund() -> None:
    clock, wallet, escrow, store, target, evidence, utxo = setup(timelock=True)
    escrow.fund(evidence)
    clock.advance(days=31)
    escrow.expire()
    assert escrow.status is Status.EXPIRED
    proposal = escrow.propose_refund(
        SignerId("buyer"),
        BtcRefundParams((utxo,), 1500, SettlementPath.TIMELOCK, TimelockMaturity(1)),
    )
    assert escrow.status is Status.REFUND_PENDING
    signed = sign(proposal.plan.psbt_base64, wallet.roots[0])
    escrow.approve(PsbtApproval(signed))
    assert escrow.status is Status.REFUND_READY
    assert "timelock" in proposal.summary().warnings
    final = escrow.finalize()
    assert final.raw_tx is not None
    assert escrow.record.proposal is not None


def test_bitcoin_duplicate_and_bad_approval() -> None:
    clock, wallet, escrow, store, target, utxo = funded()
    proposal = escrow.propose_release(
        SignerId("buyer"),
        BtcReleaseParams((utxo,), 1500),
    )
    signed = sign(proposal.plan.psbt_base64, wallet.roots[0])
    escrow.approve(PsbtApproval(signed))
    with pytest.raises(SignatureError):
        escrow.approve(PsbtApproval(signed))
    with pytest.raises((VerificationError, SignatureError)):
        escrow.approve(PsbtApproval("bad"))
    with pytest.raises(StateError):
        escrow.finalize()


def test_bitcoin_rejects_wrong_policy_signer() -> None:
    policy = QuorumPolicy(2, (SignerId("buyer"), SignerId("seller")))
    clock, wallet, escrow, store, target, evidence, utxo = setup(
        release_policy=policy
    )
    escrow.fund(evidence)
    clock.advance(hours=1)
    proposal = escrow.propose_release(
        SignerId("buyer"),
        BtcReleaseParams((utxo,), 1500),
    )
    signed = sign(proposal.plan.psbt_base64, wallet.roots[2])
    with pytest.raises(SignatureError):
        escrow.approve(PsbtApproval(signed))


def test_bitcoin_bad_params_and_broadcast() -> None:
    clock, wallet, escrow, store, target, utxo = funded()
    with pytest.raises(TermsError):
        escrow.propose_release(SignerId("buyer"), object())  # type: ignore[arg-type]
    proposal = escrow.propose_release(
        SignerId("buyer"),
        BtcReleaseParams((utxo,), 1500),
    )
    with pytest.raises((VerificationError, SignatureError)):
        escrow.mark_broadcast(BroadcastEvidence(b"\x00" * 32, proposal.payload_hash))
    with pytest.raises(VerificationError):
        escrow.approve(PsbtApproval("bad"))


def test_bitcoin_concurrent_store_conflict() -> None:
    clock, wallet, escrow, store, target, evidence, utxo = setup()
    other = BitcoinEscrow.load(escrow.terms.escrow_id, store=store, clock=clock)
    escrow.fund(evidence)
    with pytest.raises(StoreConflictError):
        other.cancel(SignerId("buyer"))


def test_bitcoin_adapter_rejects_bad_terms() -> None:
    from multisig_escrow.evm import (
        EvmAddress,
        EvmChain,
        EvmPayout,
        NativeAsset,
        SafeAccount,
        SafeVersion,
    )
    from multisig_escrow.facade import BitcoinAdapter

    safe = SafeAccount(
        EvmAddress.parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"),
        1,
        (
            EvmAddress.parse("0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"),
            EvmAddress.parse("0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB"),
        ),
        2,
        SafeVersion.V1_4_1,
    )
    clock = ManualClock()
    terms = EscrowTerms.create(
        escrow_id=EscrowId.generate(),
        chain=EvmChain(1, "ethereum", safe),
        asset=NativeAsset(1),
        amount=1,
        signers=(
            Signer(
                SignerId("buyer"),
                Role.BUYER,
                EvmAddress.parse("0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"),
            ),
            Signer(
                SignerId("seller"),
                Role.SELLER,
                EvmAddress.parse("0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB"),
            ),
        ),
        threshold=2,
        buyer_payout=EvmPayout(
            EvmAddress.parse("0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359")
        ),
        seller_payout=EvmPayout(
            EvmAddress.parse("0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB")
        ),
        funding_deadline=clock.now() + timedelta(days=1),
        settlement_deadline=clock.now() + timedelta(days=2),
        confirmation_policy=ConfirmationPolicy(1, 1),
        fee_policy=BitcoinFeePolicy(0, 0),
        now=clock.now(),
    )
    with pytest.raises(TermsError):
        BitcoinAdapter().validate_terms(terms)
