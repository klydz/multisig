from __future__ import annotations

import hashlib
from dataclasses import replace
from datetime import timedelta
from functools import lru_cache

import pytest
from embit import bip32
from embit.psbt import PSBT
from embit.script import Script
from embit.transaction import Transaction, TransactionInput, TransactionOutput
from hypothesis import given, settings
from hypothesis import strategies as st

from multisig_escrow import (
    ConfirmationPolicy,
    EscrowId,
    EscrowTerms,
    FundingError,
    ProposalId,
    Role,
    SettlementAction,
    SettlementError,
    SignatureError,
    Signer,
    SignerId,
    Status,
    TermsError,
    ValidationError,
    VerificationError,
)
from multisig_escrow.bitcoin import (
    BitcoinChain,
    BitcoinFeePolicy,
    BitcoinFundingEvidence,
    BitcoinNetwork,
    BtcAsset,
    BtcPayout,
    BtcRefundParams,
    BtcReleaseParams,
    BtcSigner,
    BtcUtxo,
    PsbtApproval,
    build_settlement_psbt,
    parse_descriptor,
    verify_final_transaction,
    verify_psbt,
)
from multisig_escrow.facade import BitcoinAdapter, _wrapper
from multisig_escrow.fsm.tokens import _issue_approval
from multisig_escrow.store import MemoryStore
from tests import test_facade_bitcoin as btc
from tests.bitcoin_vectors import MAIN_ADDRESS
from tests.fakes import FakeKey


class Wallet:
    def __init__(self, count: int) -> None:
        self.signers: list[BtcSigner] = []
        self.roots: list[bip32.HDKey] = []
        self.ids: list[SignerId] = []
        for index in range(count):
            root = bip32.HDKey.from_seed(bytes([index + 1]) * 32)
            public = root.to_public()
            signer_id = SignerId(f"s{index}")
            self.signers.append(
                BtcSigner(
                    public.to_base58(),
                    root.my_fingerprint,
                    "",
                    "0/0",
                    BitcoinNetwork.MAINNET,
                    signer_id,
                )
            )
            self.roots.append(root)
            self.ids.append(signer_id)


def make_escrow(count: int, *, threshold: int | None = None):
    clock = btc.ManualClock()
    wallet = Wallet(count)
    payout = BtcPayout.from_address(MAIN_ADDRESS, BitcoinNetwork.MAINNET)
    roles = [Role.BUYER, Role.SELLER] + [Role.SELLER] * (count - 2)
    terms = EscrowTerms.create(
        escrow_id=EscrowId.generate(),
        chain=BitcoinChain.mainnet(),
        asset=BtcAsset(),
        amount=1_000_000,
        signers=tuple(
            Signer(signer_id, role, key)
            for signer_id, role, key in zip(wallet.ids, roles, wallet.signers, strict=True)
        ),
        threshold=threshold or count,
        buyer_payout=payout,
        seller_payout=payout,
        funding_deadline=clock.now() + timedelta(days=1),
        settlement_deadline=clock.now() + timedelta(days=30),
        confirmation_policy=ConfirmationPolicy(1, 1),
        fee_policy=BitcoinFeePolicy(1000, 20_000),
        overfunding_tolerance=300_000,
        now=clock.now(),
    )
    store = MemoryStore()
    escrow = btc.BitcoinEscrow.create(terms, store=store, clock=clock)
    target = escrow.funding_target()
    tx = Transaction(
        version=2,
        vin=[TransactionInput(b"\x11" * 32, 0, sequence=0xFFFFFFFE)],
        vout=[TransactionOutput(1_200_000, Script(target.script_pubkey))],
    )
    raw = tx.serialize()
    txid = tx.txid()[::-1]
    escrow.fund(BitcoinFundingEvidence(raw, txid, 0, 1_200_000, 1, 10))
    clock.advance(hours=1)
    utxo = BtcUtxo(txid, 0, 1_200_000, target.script_pubkey, 1, 10)
    return clock, wallet, escrow, store, utxo


def _sign_all(escrow, wallet, proposal) -> None:
    for root in wallet.roots:
        escrow.approve(PsbtApproval(btc.sign(proposal.plan.psbt_base64, root)))


def test_max_signers_release() -> None:
    clock, wallet, escrow, store, utxo = make_escrow(15)
    proposal = escrow.propose_release(SignerId("s0"), BtcReleaseParams((utxo,), 3000))
    _sign_all(escrow, wallet, proposal)
    assert escrow.status is Status.RELEASE_READY
    assert len(escrow.record.approvals) == 15
    final = escrow.finalize()
    assert final.txid is not None
    assert len(final.raw_tx or b"") > 1000


def test_max_signers_refund() -> None:
    clock, wallet, escrow, store, utxo = make_escrow(15)
    proposal = escrow.propose_refund(SignerId("s1"), BtcRefundParams((utxo,), 3000))
    _sign_all(escrow, wallet, proposal)
    assert escrow.status is Status.REFUND_READY
    assert escrow.finalize().action is SettlementAction.REFUND


def test_max_inputs_and_input_limit() -> None:
    clock, wallet, escrow, store, utxo = make_escrow(2, threshold=2)
    target = escrow.funding_target()
    utxos = [utxo]
    for index in range(99):
        utxos.append(
            BtcUtxo(
                hashlib.sha256(str(index).encode()).digest(),
                0,
                20_000,
                target.script_pubkey,
                1,
                10,
            )
        )
    with pytest.raises(FundingError):
        escrow.propose_release(SignerId("s0"), BtcReleaseParams(tuple(utxos), 20_000))
    plan = build_settlement_psbt(
        target.policy,
        escrow.terms.seller_payout,
        escrow.terms.amount,
        tuple(utxos),
        20_000,
        SettlementAction.RELEASE,
        fee_policy=escrow.terms.fee_policy,
    )
    assert len(plan.utxos) == 100
    with pytest.raises(ValidationError):
        build_settlement_psbt(
            target.policy,
            escrow.terms.seller_payout,
            escrow.terms.amount,
            tuple([*utxos, utxos[0]]),
            20_000,
            SettlementAction.RELEASE,
            fee_policy=escrow.terms.fee_policy,
        )


def test_utxo_and_funding_binding() -> None:
    clock, wallet, escrow, store, utxo = make_escrow(2, threshold=2)
    adapter = BitcoinAdapter()
    funding = escrow.record.funding
    assert funding is not None

    with pytest.raises(FundingError):
        adapter.build_release(escrow.terms, object(), BtcReleaseParams((utxo,), 3000))
    with pytest.raises(FundingError):
        adapter.build_release(
            escrow.terms,
            funding,
            BtcReleaseParams((replace(utxo, txid=b"\x00" * 32),), 3000),
        )
    with pytest.raises(FundingError):
        adapter.build_release(
            escrow.terms,
            funding,
            BtcReleaseParams((replace(utxo, amount=utxo.amount + 1),), 3000),
        )

    wrong_script = replace(utxo, script_pubkey=b"\x00")
    with pytest.raises(SettlementError):
        adapter.build_release(escrow.terms, funding, BtcReleaseParams((wrong_script,), 3000))

    target = escrow.funding_target()
    duplicate = BtcUtxo(utxo.txid, utxo.output_index, utxo.amount, utxo.script_pubkey, 1, 10)
    with pytest.raises(FundingError):
        adapter.build_release(escrow.terms, funding, BtcReleaseParams((utxo, duplicate), 3000))

    other = BtcUtxo(b"\x22" * 32, 0, 600_000, target.script_pubkey, 1, 10)
    with pytest.raises(FundingError):
        adapter.build_release(escrow.terms, funding, BtcReleaseParams((other,), 3000))


def token(escrow, wrapper, signer_id: str, signature_hash: bytes, **changes):
    values = {
        "escrow_id": escrow.terms.escrow_id,
        "terms_hash": escrow.terms_hash,
        "proposal_id": wrapper.proposal_id,
        "signer_id": SignerId(signer_id),
        "payload_hash": wrapper.payload_hash,
        "signature_hash": signature_hash,
        "terms": escrow.terms,
    }
    values.update(changes)
    return _issue_approval(**values)


def signed_pair(escrow, wallet, proposal):
    first = PSBT.from_base64(btc.sign(proposal.plan.psbt_base64, wallet.roots[0]))
    second = PSBT.from_base64(btc.sign(proposal.plan.psbt_base64, wallet.roots[1]))
    adapter = BitcoinAdapter()
    policy = adapter._policy(escrow.terms)
    first_hash = adapter._signature_hash(first, policy.signers[0].public_key())
    second_hash = adapter._signature_hash(second, policy.signers[1].public_key())
    return first.to_base64(), second.to_base64(), first_hash, second_hash


def test_adapter_finalize_binds_tokens() -> None:
    clock, wallet, escrow, store, utxo = make_escrow(2, threshold=2)
    proposal = escrow.propose_release(SignerId("s0"), BtcReleaseParams((utxo,), 3000))
    wrapper = _wrapper(escrow.record.proposal)
    first, second, first_hash, second_hash = signed_pair(escrow, wallet, proposal)
    adapter = BitcoinAdapter()

    good_first = token(escrow, wrapper, "s0", first_hash)
    good_second = token(escrow, wrapper, "s1", second_hash)
    assert adapter.finalize(wrapper, (good_first, good_second), (first, second), escrow.terms)

    for bad in (
        token(escrow, wrapper, "s0", first_hash, escrow_id=EscrowId.generate()),
        token(escrow, wrapper, "s0", first_hash, terms_hash=b"\x00" * 32),
        token(escrow, wrapper, "s0", first_hash, proposal_id=ProposalId(b"\x99" * 32)),
        token(escrow, wrapper, "s0", first_hash, payload_hash=b"\x00" * 32),
    ):
        with pytest.raises(SignatureError):
            adapter.finalize(wrapper, (bad,), (first,), escrow.terms)

    duplicate = token(escrow, wrapper, "s0", b"\x00" * 32)
    with pytest.raises(SignatureError):
        adapter.finalize(wrapper, (good_first, duplicate), (first, second), escrow.terms)
    bad_hash = token(escrow, wrapper, "s0", b"\x00" * 32)
    with pytest.raises(SignatureError):
        adapter.finalize(wrapper, (bad_hash,), (first,), escrow.terms)
    ghost = token(escrow, wrapper, "ghost", first_hash)
    with pytest.raises(SignatureError):
        adapter.finalize(wrapper, (ghost,), (first,), escrow.terms)
    with pytest.raises(SettlementError):
        adapter.finalize(wrapper, (good_first,), (), escrow.terms)


def test_bitcoin_token_signer_type_and_signature_helper() -> None:
    clock, wallet, escrow, store, utxo = make_escrow(2, threshold=2)
    proposal = escrow.propose_release(SignerId("s0"), BtcReleaseParams((utxo,), 3000))
    wrapper = _wrapper(escrow.record.proposal)
    first = btc.sign(proposal.plan.psbt_base64, wallet.roots[0])
    parsed = PSBT.from_base64(first)
    adapter = BitcoinAdapter()
    public = adapter._policy(escrow.terms).signers[0].public_key()
    assert adapter._signature_hash(parsed, public)
    with pytest.raises(SignatureError):
        adapter._signature_hash(PSBT.from_base64(proposal.plan.psbt_base64), public)
    with pytest.raises(SignatureError):
        adapter._signature_hash(type("P", (), {"inputs": []})(), b"\x02" * 33)

    with pytest.raises(SignatureError):
        adapter.verify_approval(wrapper, PsbtApproval(proposal.plan.psbt_base64), escrow.terms)

    bad_signer = replace(escrow.terms.signers[0])
    object.__setattr__(bad_signer, "key", FakeKey("bad"))
    broken = replace(escrow.terms)
    object.__setattr__(broken, "signers", (bad_signer, escrow.terms.signers[1]))
    token_bad = token(
        escrow,
        wrapper,
        "s0",
        hashlib.sha256(b"\x00").digest(),
        terms_hash=broken.terms_hash,
    )
    with pytest.raises(TermsError):
        adapter.finalize(wrapper, (token_bad,), (first,), broken)


def test_low_confirmation_and_verify_edges() -> None:
    clock, wallet, escrow, store, utxo = make_escrow(2, threshold=2)
    adapter = BitcoinAdapter()
    funding = escrow.record.funding
    assert funding is not None
    low = replace(utxo, confirmations=0)
    with pytest.raises(FundingError):
        adapter.build_release(escrow.terms, funding, BtcReleaseParams((low,), 3000))

    proposal = escrow.propose_release(SignerId("s0"), BtcReleaseParams((utxo,), 3000))
    wrapper = _wrapper(escrow.record.proposal)
    signed = btc.sign(proposal.plan.psbt_base64, wallet.roots[0])
    bad_signer = replace(escrow.terms.signers[0])
    object.__setattr__(bad_signer, "key", FakeKey("bad"))
    broken = replace(escrow.terms)
    object.__setattr__(broken, "signers", (bad_signer, escrow.terms.signers[1]))
    with pytest.raises(TermsError):
        adapter.verify_approval(wrapper, PsbtApproval(signed), broken)

    with pytest.raises(ValidationError):
        BtcSigner(
            wallet.roots[0].to_base58(),
            wallet.roots[0].my_fingerprint,
            "",
            "0/0",
            BitcoinNetwork.MAINNET,
        )


def test_bitcoin_final_transaction_mutation() -> None:
    clock, wallet, escrow, store, target, utxo, proposal, final = btc.released()
    plan = proposal.plan.chain_payload
    tx = Transaction.parse(final.raw_tx)
    tx.vout[0].value += 1
    with pytest.raises(VerificationError):
        verify_final_transaction(tx.serialize(), plan)


def test_bitcoin_final_transaction_fee_and_threshold() -> None:
    clock, wallet, escrow, store, target, utxo, proposal, final = btc.released()
    plan = proposal.plan.chain_payload
    object.__setattr__(plan, "fee", plan.fee + 1)
    object.__setattr__(plan, "change", plan.change - 1)
    with pytest.raises(VerificationError):
        verify_final_transaction(final.raw_tx, plan)

    plan = proposal.plan.chain_payload
    object.__setattr__(plan.policy, "threshold", 16)
    with pytest.raises(VerificationError):
        verify_final_transaction(final.raw_tx, plan)


def test_psbt_fee_guard() -> None:
    clock, wallet, escrow, store, target, utxo, proposal, _final = btc.released()
    plan = proposal.plan.chain_payload
    object.__setattr__(plan, "fee", plan.fee + 1)
    object.__setattr__(plan, "change", plan.change - 1)
    signed = btc.sign(plan.psbt_base64, wallet.roots[0])
    with pytest.raises(VerificationError):
        verify_psbt(signed, plan)


def test_witness_script_boundaries() -> None:
    from multisig_escrow.bitcoin import witness_script_script_pubkey

    with pytest.raises(ValidationError):
        witness_script_script_pubkey(b"")
    with pytest.raises(ValidationError):
        witness_script_script_pubkey(b"\x00" * 10_001)
    assert witness_script_script_pubkey(b"\x51").startswith(b"\x00\x20")


def test_psbt_size_limit() -> None:
    plan = fuzz_plan()
    with pytest.raises(VerificationError):
        verify_psbt("A" * (1024 * 1024 + 1), plan)


@settings(max_examples=200, deadline=None)
@given(st.text(max_size=300))
def test_descriptor_parser_is_total(value: str) -> None:
    try:
        parse_descriptor(value)
    except (ValidationError, ValueError):
        pass


@lru_cache(maxsize=1)
def fuzz_plan():
    clock, wallet, escrow, store, utxo = make_escrow(2, threshold=2)
    proposal = escrow.propose_release(SignerId("s0"), BtcReleaseParams((utxo,), 3000))
    return proposal.plan.chain_payload


@settings(max_examples=150, deadline=None)
@given(st.text(max_size=300))
def test_psbt_parser_is_total(value: str) -> None:
    try:
        verify_psbt(value, fuzz_plan())
    except (VerificationError, SignatureError):
        pass
