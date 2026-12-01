from __future__ import annotations

from dataclasses import replace
from datetime import datetime

import pytest
from eth_abi.abi import encode

from multisig_escrow import (
    BroadcastEvidence,
    Escrow,
    EscrowId,
    FinalizedSettlement,
    SettlementAction,
    SignerId,
    Status,
    SystemClock,
)
from multisig_escrow.bitcoin import (
    BitcoinNetwork,
    BtcAsset,
    BtcPayout,
    BtcRefundParams,
    BtcReleaseParams,
    BtcUtxo,
    PsbtApproval,
    TimelockMaturity,
)
from multisig_escrow.core import (
    FundingError,
    SettlementError,
    StateError,
    TermsError,
    ValidationError,
    VerificationError,
)
from multisig_escrow.evm import (
    EvmAddress,
    EvmPayout,
    EvmRefundParams,
    EvmReleaseParams,
    NativeAsset,
    SafeFundingEvidence,
    SafeFundingTarget,
)
from multisig_escrow.facade import BitcoinAdapter, EvmAdapter, _ApprovalProof, _proof_list
from multisig_escrow.store import MemoryStore, StoreConflictError
from tests import test_facade_bitcoin as btc
from tests import test_facade_evm as evm
from tests.bitcoin_vectors import TEST_ADDRESS
from tests.fakes import make_terms


def test_bitcoin_type_edges() -> None:
    assert BtcAsset().to_canonical() == {"symbol": "BTC", "decimals": 8}
    with pytest.raises(ValidationError):
        BtcAsset("BTC", 7)
    with pytest.raises(ValidationError):
        BtcAsset("ETH", 8)
    with pytest.raises(ValidationError):
        BtcAsset().validate_amount(0)
    with pytest.raises(ValidationError):
        BtcAsset().validate_amount(2_100_000_000_000_001)
    utxo = BtcUtxo(b"\x11" * 32, 0, 1, b"\x51", 1)
    with pytest.raises(ValidationError):
        BtcReleaseParams((), 1)
    with pytest.raises(ValidationError):
        BtcReleaseParams((object(),), 1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        BtcReleaseParams((utxo,), True)
    with pytest.raises(ValidationError):
        BtcRefundParams((object(),), 1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        BtcRefundParams((utxo,), 1, "primary")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        BtcRefundParams((utxo,), 1, maturity=object())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        PsbtApproval("")
    with pytest.raises(ValidationError):
        PsbtApproval(1)  # type: ignore[arg-type]
    assert BtcRefundParams((utxo,), 1, maturity=TimelockMaturity(1)).maturity


def test_evm_type_edges() -> None:
    address = evm.ADDRESSES[0]
    zero = EvmAddress.zero()
    with pytest.raises(ValidationError):
        EvmPayout("address")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        EvmPayout(zero)
    with pytest.raises(ValidationError):
        EvmPayout(address, 0)
    payout = EvmPayout.from_chain(address, 1)
    assert payout.display() == address.value
    assert payout.validate() is None
    assert payout.to_canonical()["chain_id"] == 1
    assert payout.chain.to_canonical()["kind"] == "evm"
    assert EvmPayout(address, 1).chain == EvmPayout(address, 1).chain
    with pytest.raises(ValidationError):
        SafeFundingTarget("safe", 1, NativeAsset(1), 1, 1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        SafeFundingTarget(zero, 1, NativeAsset(1), 1, 1)
    with pytest.raises(ValidationError):
        SafeFundingEvidence("safe", 1, NativeAsset(1), b"\x00" * 32, 1, 1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        SafeFundingEvidence(zero, 1, NativeAsset(1), b"\x00" * 32, 1, 1)
    with pytest.raises(ValidationError):
        EvmReleaseParams(-1)
    with pytest.raises(ValidationError):
        EvmReleaseParams(True)
    with pytest.raises(ValidationError):
        EvmRefundParams(-1)
    target = SafeFundingTarget(address, 1, NativeAsset(1), 10, 1)
    assert target.address == address.value
    assert target.to_canonical()["amount"] == 10
    evidence = SafeFundingEvidence(address, 1, NativeAsset(1), b"\x22" * 32, 10, 1)
    assert evidence.to_canonical()["txid"] == "22" * 32


def test_store_terms_conflict() -> None:
    store = MemoryStore()
    first = btc.setup()[2].record
    store.save(first, 0)
    other_terms = replace(make_terms(), escrow_id=first.terms.escrow_id)
    other = replace(first, terms=other_terms, terms_hash=other_terms.terms_hash, revision=1)
    with pytest.raises(StoreConflictError):
        store.save(other, 0)


def test_result_and_evidence_validation() -> None:
    assert isinstance(SystemClock().now(), datetime)
    final = FinalizedSettlement(
        SettlementAction.RELEASE,
        b"\x11" * 32,
        b"\x22" * 32,
        b"\x33",
        None,
        None,
        0,
        1,
        b"\x44" * 32,
    )
    assert final.raw_tx_hex == "33"
    assert final.calldata_hex is None
    assert final.txid_hex == "44" * 32
    for change in (
        {"action": "release"},
        {"payload_hash": b"\x00"},
        {"expected_txid": b"\x00"},
        {"raw_tx": b""},
        {"calldata": b""},
        {"outer_to": ""},
        {"outer_value": True},
        {"fee": -1},
        {"txid": b"\x00"},
    ):
        with pytest.raises(ValidationError):
            replace(final, **change)
    evidence = BroadcastEvidence(b"\x11" * 32, b"\x22" * 32)
    assert evidence.raw_tx is None
    for change in (
        {"txid": b"\x00"},
        {"payload_hash": b"\x00"},
        {"raw_tx": b""},
        {"safe_execution_log": b""},
    ):
        with pytest.raises(ValidationError):
            replace(evidence, **change)


def test_proof_list_edges() -> None:
    proof = _ApprovalProof(SignerId("buyer"), b"\x11" * 32)
    assert _proof_list(proof) == (proof,)
    with pytest.raises(VerificationError):
        _proof_list(object())
    with pytest.raises(VerificationError):
        _proof_list((proof, object()))


def test_escrow_type_and_state_edges() -> None:
    clock, wallet, escrow, store, target, evidence, utxo = btc.setup()
    with pytest.raises(ValidationError):
        Escrow.create(object(), BitcoinAdapter(), store, clock)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Escrow.load(object(), BitcoinAdapter(), store, clock)  # type: ignore[arg-type]
    with pytest.raises(StateError):
        escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    with pytest.raises(StateError):
        escrow.propose_refund(SignerId("buyer"), BtcRefundParams((utxo,), 1500))
    with pytest.raises(StateError):
        escrow.approve(PsbtApproval("bad"))
    with pytest.raises(StateError):
        escrow.mark_broadcast(BroadcastEvidence(b"\x00" * 32, b"\x00" * 32))
    with pytest.raises(StateError):
        escrow._proposal(plan=object())  # type: ignore[arg-type]

    class BadStore:
        def __init__(self, value): self.value = value
        def load(self, escrow_id): return self.value
        def save(self, record, expected_revision): pass

    with pytest.raises(StateError):
        Escrow.load(escrow.terms.escrow_id, BitcoinAdapter(), BadStore(object()), clock)  # type: ignore[arg-type]
    bad_record = replace(escrow.record, terms_hash=b"\x00" * 32)
    with pytest.raises(StateError):
        Escrow.load(escrow.terms.escrow_id, BitcoinAdapter(), BadStore(bad_record), clock)  # type: ignore[arg-type]


def test_bitcoin_adapter_edges() -> None:
    clock, wallet, escrow, store, target, evidence, utxo = btc.setup()
    adapter = BitcoinAdapter()
    original = escrow.terms
    for field, value in (
        ("chain", object()),
        ("asset", object()),
        ("buyer_payout", object()),
        ("seller_payout", object()),
    ):
        broken = replace(original)
        object.__setattr__(broken, field, value)
        with pytest.raises(TermsError):
            adapter.validate_terms(broken)
    wrong_network = BtcPayout.from_address(TEST_ADDRESS, BitcoinNetwork.TESTNET)
    broken = replace(original)
    object.__setattr__(broken, "buyer_payout", wrong_network)
    with pytest.raises(TermsError):
        adapter.validate_terms(broken)
    broken = replace(original)
    object.__setattr__(broken, "timelock", object())
    with pytest.raises(TermsError):
        adapter.validate_terms(broken)
    with pytest.raises(FundingError):
        adapter.verify_funding(original, object(), evm.context(clock))
    low = replace(utxo, confirmations=0)
    with pytest.raises(FundingError):
        adapter.build_release(original, escrow.record.funding, BtcReleaseParams((low,), 1500))
    with pytest.raises(TermsError):
        adapter.build_release(original, None, object())
    with pytest.raises(TermsError):
        adapter.build_refund(
            original,
            None,
            BtcRefundParams((utxo,), 1500, btc.SettlementPath.TIMELOCK, TimelockMaturity(1)),
        )
    with pytest.raises(TermsError):
        adapter.verify_approval(object(), object(), original)  # type: ignore[arg-type]


def test_evm_adapter_edges() -> None:
    clock, escrow, store = evm.create()
    adapter = EvmAdapter()
    original = escrow.terms
    for field, value in (
        ("chain", object()),
        ("asset", object()),
        ("buyer_payout", object()),
        ("seller_payout", object()),
    ):
        broken = replace(original)
        object.__setattr__(broken, field, value)
        with pytest.raises(TermsError):
            adapter.validate_terms(broken)
    address = evm.ADDRESSES[0]
    evidence = SafeFundingEvidence(address, 1, NativeAsset(1), b"\x22" * 32, 10**18, 1)
    with pytest.raises(FundingError):
        adapter.verify_funding(original, object(), evm.context(clock))
    for field, value in (
        ("safe", evm.ADDRESSES[1]),
        ("chain_id", 2),
        ("amount", 1),
        ("amount", 10**19),
        ("confirmations", 0),
    ):
        broken = replace(evidence)
        object.__setattr__(broken, field, value)
        with pytest.raises(FundingError):
            adapter.verify_funding(original, broken, evm.context(clock))
    with pytest.raises(TermsError):
        adapter.build_release(original, None, object())
    with pytest.raises(TermsError):
        adapter.build_refund(original, None, object())
    with pytest.raises(TermsError):
        adapter.verify_approval(object(), object(), original)  # type: ignore[arg-type]
    _, ready_escrow, _, _ = evm.ready()
    from multisig_escrow.facade import _wrapper

    wrapper = _wrapper(ready_escrow._record.proposal)
    with pytest.raises(SettlementError):
        adapter.finalize(wrapper, (), (), ready_escrow.terms)


def test_finalize_after_load_with_store_payloads() -> None:
    clock, wallet, escrow, store, target, utxo, proposal, final = btc.released()
    loaded = btc.BitcoinEscrow.load(escrow.terms.escrow_id, store=store, clock=clock)
    assert loaded.finalize().raw_tx == final.raw_tx

    class BareStore:
        def __init__(self, source): self.source = source
        def load(self, escrow_id): return self.source.load(escrow_id)
        def save(self, record, expected_revision):
            self.source.save(record, expected_revision)

    bare = BareStore(store)
    loaded = btc.BitcoinEscrow.load(escrow.terms.escrow_id, store=bare, clock=clock)
    with pytest.raises(SettlementError):
        loaded.finalize()


def test_bitcoin_broadcast_edges() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    plan = escrow._record.proposal
    from multisig_escrow.facade import _wrapper

    wrapper = _wrapper(plan)
    adapter = BitcoinAdapter()
    with pytest.raises(VerificationError):
        adapter.verify_broadcast(
            wrapper,
            BroadcastEvidence(b"\x00" * 32, wrapper.payload_hash),
            escrow.terms,
        )
    with pytest.raises(VerificationError):
        adapter.verify_broadcast(
            wrapper,
            BroadcastEvidence(b"\x00" * 32, b"\x00" * 32, b"\x00"),
            escrow.terms,
        )


def test_evm_broadcast_log_shapes() -> None:
    clock, escrow, store, proposal = evm.ready()
    final = escrow.finalize()
    adapter = EvmAdapter()
    from multisig_escrow.facade import _wrapper

    wrapper = _wrapper(escrow._record.proposal)
    log64 = encode(("bytes32", "uint256"), [final.payload_hash, 0])
    from multisig_escrow.evm.verify import EXECUTION_SUCCESS_TOPIC

    log96 = EXECUTION_SUCCESS_TOPIC + log64
    assert adapter.verify_broadcast(
        wrapper,
        BroadcastEvidence(b"\x33" * 32, final.payload_hash, safe_execution_log=log96),
        escrow.terms,
    ).txid == b"\x33" * 32
    with pytest.raises(VerificationError):
        adapter.verify_broadcast(
            wrapper,
            BroadcastEvidence(b"\x33" * 32, final.payload_hash, safe_execution_log=log64),
            escrow.terms,
        )
    with pytest.raises(VerificationError):
        adapter.verify_broadcast(
            wrapper,
            BroadcastEvidence(b"\x33" * 32, final.payload_hash),
            escrow.terms,
        )
    with pytest.raises(VerificationError):
        adapter.verify_broadcast(
            wrapper,
            BroadcastEvidence(b"\x33" * 32, final.payload_hash, safe_execution_log=b"\x00" * 7),
            escrow.terms,
        )


def test_bitcoin_primary_refund_and_abandon() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    release = escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    assert release.action is SettlementAction.RELEASE
    escrow.abandon(SignerId("buyer"))
    assert escrow.status is Status.FUNDED
    refund = escrow.propose_refund(SignerId("buyer"), BtcRefundParams((utxo,), 1500))
    assert refund.action is SettlementAction.REFUND
    first = btc.sign(refund.plan.psbt_base64, wallet.roots[0])
    second = btc.sign(refund.plan.psbt_base64, wallet.roots[1])
    escrow.approve(first)
    escrow.approve(second)
    final = escrow.finalize()
    assert final.action is SettlementAction.REFUND


def test_bitcoin_multi_signature_psbt_and_empty_payloads() -> None:
    from embit.psbt import PSBT

    from multisig_escrow.facade import _wrapper

    clock, wallet, escrow, store, target, utxo = btc.funded()
    proposal = escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    psbt = PSBT.from_base64(proposal.plan.psbt_base64)
    for root in wallet.roots:
        psbt.sign_with(root)
    escrow.approve(psbt.to_base64())
    assert escrow.status is Status.RELEASE_READY
    assert len(escrow.record.approvals) == 2
    final = escrow.finalize()
    assert final.raw_tx is not None
    wrapper = _wrapper(escrow.record.proposal)
    with pytest.raises(SettlementError):
        BitcoinAdapter().finalize(wrapper, (), (), escrow.terms)


def test_bitcoin_additional_adapter_edges() -> None:
    from multisig_escrow.facade import _wrapper

    clock, wallet, escrow, store, target, utxo = btc.funded()
    adapter = BitcoinAdapter()
    with pytest.raises(TermsError):
        adapter.build_refund(escrow.terms, None, object())
    proposal = escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    wrapper = _wrapper(escrow.record.proposal)
    with pytest.raises(VerificationError):
        adapter.verify_approval(wrapper, PsbtApproval("bad"), escrow.terms)
    final = escrow.approve(btc.sign(proposal.plan.psbt_base64, wallet.roots[0]))
    assert final.status is Status.RELEASE_PENDING
    wrong_expected = replace(wrapper, expected_txid=b"\x00" * 32)
    first = btc.sign(proposal.plan.psbt_base64, wallet.roots[1])
    escrow.approve(first)
    complete = escrow.finalize()
    with pytest.raises(VerificationError):
        adapter.verify_broadcast(
            wrong_expected,
            BroadcastEvidence(complete.txid, complete.payload_hash, complete.raw_tx),
            escrow.terms,
        )


def test_evm_additional_adapter_edges(monkeypatch) -> None:
    from multisig_escrow.facade import _wrapper

    clock, escrow, store = evm.create()
    adapter = EvmAdapter()
    original = escrow.terms
    safe_bad = replace(original.chain.safe)
    chain_bad = replace(original.chain)
    object.__setattr__(chain_bad, "safe", object())
    broken = replace(original)
    object.__setattr__(broken, "chain", chain_bad)
    with pytest.raises(TermsError):
        adapter.validate_terms(broken)

    safe_bad = replace(original.chain.safe)
    object.__setattr__(safe_bad, "threshold", 3)
    chain_bad = replace(original.chain)
    object.__setattr__(chain_bad, "safe", safe_bad)
    broken = replace(original)
    object.__setattr__(broken, "chain", chain_bad)
    with pytest.raises(TermsError):
        adapter.validate_terms(broken)

    bad_signer = replace(original.signers[0])
    object.__setattr__(bad_signer, "key", object())
    broken = replace(original)
    object.__setattr__(broken, "signers", (bad_signer, original.signers[1]))
    with pytest.raises(TermsError):
        adapter.validate_terms(broken)

    bad_signer = replace(original.signers[0])
    object.__setattr__(bad_signer, "key", EvmAddress.zero())
    broken = replace(original)
    object.__setattr__(broken, "signers", (bad_signer, original.signers[1]))
    with pytest.raises(TermsError):
        adapter.validate_terms(broken)

    broken = replace(original)
    object.__setattr__(broken, "buyer_payout", EvmPayout(evm.ADDRESSES[0], 2))
    with pytest.raises(TermsError):
        adapter.validate_terms(broken)

    broken = replace(original)
    object.__setattr__(broken, "asset", object())
    with pytest.raises(TermsError):
        adapter._build(broken, EvmPayout(evm.ADDRESSES[0], 1), 1)

    _, ready_escrow, _, _ = evm.ready()
    final = ready_escrow.finalize()
    wrapper = _wrapper(ready_escrow.record.proposal)
    with pytest.raises(VerificationError):
        adapter.verify_broadcast(
            wrapper,
            BroadcastEvidence(b"\x00" * 32, b"\x00" * 32, safe_execution_log=final.payload_hash),
            ready_escrow.terms,
        )

    import eth_abi.abi as abi

    def broken_decode(*args, **kwargs):
        raise ValueError("decode")

    monkeypatch.setattr(abi, "decode", broken_decode)
    with pytest.raises(VerificationError):
        adapter.verify_broadcast(
            wrapper,
            BroadcastEvidence(
                b"\x00" * 32,
                final.payload_hash,
                safe_execution_log=b"\x00" * 64,
            ),
            ready_escrow.terms,
        )


def test_evm_payout_validate_zero() -> None:
    payout = EvmPayout(evm.ADDRESSES[0], 1)
    object.__setattr__(payout, "address", EvmAddress.zero())
    with pytest.raises(ValidationError):
        payout.validate()


def test_load_escrow_id_mismatch() -> None:
    clock, wallet, escrow, store, target, evidence, utxo = btc.setup()
    other_terms = replace(escrow.terms, escrow_id=EscrowId.generate())
    other_record = replace(
        escrow.record,
        terms=other_terms,
        terms_hash=other_terms.terms_hash,
    )

    class BadStore:
        def load(self, escrow_id): return other_record
        def save(self, record, expected_revision): pass

    with pytest.raises(StateError):
        Escrow.load(escrow.terms.escrow_id, BitcoinAdapter(), BadStore(), clock)  # type: ignore[arg-type]


def test_bitcoin_policy_signer_type() -> None:
    clock, wallet, escrow, store, target, evidence, utxo = btc.setup()
    bad = replace(escrow.terms.signers[0])
    object.__setattr__(bad, "key", object())
    broken = replace(escrow.terms)
    object.__setattr__(broken, "signers", (bad, escrow.terms.signers[1]))
    with pytest.raises(TermsError):
        BitcoinAdapter()._policy(broken)


def test_bitcoin_broadcast_txid_mismatch() -> None:
    from multisig_escrow.facade import _wrapper

    clock, wallet, escrow, store, target, utxo, proposal, final = btc.released()
    wrapper = _wrapper(escrow.record.proposal)
    with pytest.raises(VerificationError):
        BitcoinAdapter().verify_broadcast(
            wrapper,
            BroadcastEvidence(b"\x00" * 32, final.payload_hash, final.raw_tx),
            escrow.terms,
        )
