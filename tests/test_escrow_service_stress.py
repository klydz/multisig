from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from typing import Any

import pytest
from eth_keys import keys
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from examples.escrow_service import EscrowService
from multisig_escrow import (
    BroadcastEvidence,
    ConfirmationPolicy,
    EscrowError,
    EscrowId,
    EscrowTerms,
    FeePolicy,
    QuorumPolicy,
    Role,
    Signer,
    SignerId,
    StateError,
)
from multisig_escrow.core import ChainTip, EvidenceContext
from multisig_escrow.core.errors import FundingError, ValidationError, VerificationError
from multisig_escrow.evm import (
    EvmAddress,
    EvmChain,
    EvmPayout,
    EvmReleaseParams,
    NativeAsset,
    SafeAccount,
    SafeDeployment,
    SafeFundingEvidence,
    SafeVersion,
)
from multisig_escrow.monero import (
    MoneroAdapter,
    MoneroApproval,
    MoneroOutputBinding,
    MoneroReleaseParams,
)
from multisig_escrow.store import MemoryStore
from tests import test_facade_bitcoin as btc
from tests import test_facade_evm as evm
from tests.test_monero_foundation import (
    _NOW,
    _evidence,
    _funding_context,
    _FundingVerifier,
    _pre_signed_setup,
    _terms,
)


class RacingStore:
    """Barrier one pair of loads so two writers race on the same revision."""

    def __init__(self, inner: MemoryStore) -> None:
        self.inner = inner
        self._lock = threading.Lock()
        self._barrier = threading.Barrier(2)
        self._pending = 0

    def arm(self) -> None:
        with self._lock:
            self._pending = 2
            self._barrier = threading.Barrier(2)

    def load(self, escrow_id: EscrowId) -> Any:
        record = self.inner.load(escrow_id)
        with self._lock:
            wait = self._pending > 0
            if wait:
                self._pending -= 1
        if wait:
            self._barrier.wait(timeout=10)
        return record

    def save(self, record: Any, expected_revision: int) -> None:
        self.inner.save(record, expected_revision)

    def save_payload(self, escrow_id: EscrowId, signature_hash: bytes, payload: object) -> None:
        self.inner.save_payload(escrow_id, signature_hash, payload)

    def load_payload(self, escrow_id: EscrowId, signature_hash: bytes) -> object:
        return self.inner.load_payload(escrow_id, signature_hash)


def _monero_terms_with_valid_addresses():
    return _terms()


def test_concurrent_bitcoin_approvals_are_store_safe() -> None:
    clock, wallet, source, _store, _target, evidence, utxo = btc.setup()
    service = EscrowService(clock=clock)
    escrow_id = service.create_bitcoin(source.terms)
    service.fund_bitcoin(escrow_id, evidence)
    proposal = service.propose_release_bitcoin(
        escrow_id,
        SignerId("buyer"),
        btc.BtcReleaseParams((utxo,), 1500),
    )
    first = btc.sign(proposal.plan.psbt_base64, wallet.roots[0])
    second = btc.sign(proposal.plan.psbt_base64, wallet.roots[1])
    racing = RacingStore(service.store)
    service.store = racing
    racing.arm()

    def approve(signature: str) -> object:
        try:
            return service.approve_bitcoin(escrow_id, btc.PsbtApproval(signature))
        except Exception as exc:  # noqa: BLE001
            return exc

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(approve, (first, second)))
    assert any(isinstance(item, EscrowError) for item in results)
    service.store = racing.inner
    for signature in (first, second):
        try:
            service.approve_bitcoin(escrow_id, btc.PsbtApproval(signature))
        except EscrowError:
            pass
    assert service.status(escrow_id) == "release_ready"


def test_concurrent_evm_approvals_are_store_safe() -> None:
    clock = evm.ManualClock()
    service = EscrowService(clock=clock)
    terms = evm.terms()
    escrow_id = service.create_evm(terms)
    evidence = SafeFundingEvidence(
        terms.chain.safe.address,
        1,
        terms.asset,
        b"\x22" * 32,
        terms.amount,
        1,
        10,
    )
    service.fund_evm(escrow_id, evidence, evm.context(clock))
    proposal = service.propose_release_evm(
        escrow_id,
        SignerId("buyer"),
        EvmReleaseParams(7),
    )
    digest = proposal.plan.signing_hash
    approvals = tuple(
        evm.SafeApproval(key.sign_msg_hash(digest).to_bytes())
        for key in (evm.KEYS[0], evm.KEYS[1])
    )
    racing = RacingStore(service.store)
    service.store = racing
    racing.arm()

    def approve(approval: Any) -> object:
        try:
            return service.approve_evm(escrow_id, approval)
        except Exception as exc:  # noqa: BLE001
            return exc

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(approve, approvals))
    assert any(isinstance(item, EscrowError) for item in results)
    service.store = racing.inner
    for approval in approvals:
        try:
            service.approve_evm(escrow_id, approval)
        except EscrowError:
            pass
    assert service.status(escrow_id) == "release_ready"


def test_concurrent_bitcoin_proposals_do_not_duplicate() -> None:
    clock, _wallet, source, _store, _target, evidence, utxo = btc.setup()
    service = EscrowService(clock=clock)
    escrow_id = service.create_bitcoin(source.terms)
    service.fund_bitcoin(escrow_id, evidence)
    params = btc.BtcReleaseParams((utxo,), 1500)
    racing = RacingStore(service.store)
    service.store = racing
    racing.arm()

    def propose() -> object:
        try:
            return service.propose_release_bitcoin(escrow_id, SignerId("buyer"), params)
        except Exception as exc:  # noqa: BLE001
            return exc

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: propose(), range(2)))
    assert any(isinstance(item, EscrowError) for item in results)
    service.store = racing.inner
    assert service.status(escrow_id) == "release_pending"
    assert service.record(escrow_id).proposal is not None


def test_cross_chain_and_malformed_evidence_fail_closed() -> None:
    clock, _wallet, source, _store, _target, btc_evidence, _utxo = btc.setup()
    service = EscrowService(clock=clock)
    btc_id = service.create_bitcoin(source.terms)
    with pytest.raises(FundingError):
        service.fund_bitcoin(btc_id, _evidence())
    assert service.status(btc_id) == "draft"

    evm_clock = evm.ManualClock()
    evm_service = EscrowService(clock=evm_clock)
    evm_terms = evm.terms()
    evm_id = evm_service.create_evm(evm_terms)
    with pytest.raises(EscrowError):
        evm_service.load_evm(btc_id)
    with pytest.raises(EscrowError):
        service.load_bitcoin(evm_id)

    monero_terms, _private, _key, _image, _plan = _pre_signed_setup()
    monero_service = EscrowService(clock=btc.ManualClock())
    monero_id = monero_service.create_monero(monero_terms)
    with pytest.raises(ValidationError):
        monero_service.fund_monero(
            monero_id,
            btc_evidence,  # type: ignore[arg-type]
            _funding_context(),
            verifier=_FundingVerifier(),
        )
    with pytest.raises((EscrowError, KeyError)):
        evm_service.fund_monero(
            btc_id,  # type: ignore[arg-type]
            _evidence(),
            _funding_context(),
            verifier=_FundingVerifier(),
        )


def test_missing_and_failing_monero_verifiers_fail_closed() -> None:
    terms, _private, _key, _image, _plan = _pre_signed_setup()
    service = EscrowService(clock=btc.ManualClock())
    escrow_id = service.create_monero(terms)
    with pytest.raises(VerificationError):
        service.fund_monero(escrow_id, _evidence(), _funding_context())
    with pytest.raises(VerificationError):
        service.fund_monero(
            escrow_id,
            _evidence(),
            _funding_context(),
            verifier=object(),  # type: ignore[arg-type]
        )
    class Broken:
        def verify(self, terms: object, evidence: object, context: object) -> None:
            raise RuntimeError("verifier down")

    with pytest.raises(RuntimeError):
        service.fund_monero(
            escrow_id,
            _evidence(),
            _funding_context(),
            verifier=Broken(),
        )
    assert service.status(escrow_id) == "draft"


def test_repeated_finalize_and_broadcast_are_idempotent_or_rejected() -> None:
    clock, wallet, source, _store, _target, evidence, utxo = btc.setup()
    service = EscrowService(clock=clock)
    escrow_id = service.create_bitcoin(source.terms)
    service.fund_bitcoin(escrow_id, evidence)
    proposal = service.propose_release_bitcoin(
        escrow_id,
        SignerId("buyer"),
        btc.BtcReleaseParams((utxo,), 1500),
    )
    for index in (0, 1):
        service.approve_bitcoin(
            escrow_id,
            btc.PsbtApproval(btc.sign(proposal.plan.psbt_base64, wallet.roots[index])),
        )
    first = service.finalize_bitcoin(escrow_id)
    second = service.finalize_bitcoin(escrow_id)
    assert first.raw_tx == second.raw_tx
    broadcast = BroadcastEvidence(first.txid, first.payload_hash, first.raw_tx)
    service.mark_broadcast_bitcoin(escrow_id, broadcast)
    with pytest.raises(StateError):
        service.mark_broadcast_bitcoin(escrow_id, broadcast)
    with pytest.raises(StateError):
        service.finalize_bitcoin(escrow_id)
    service.confirm_bitcoin(escrow_id, first.txid, 1)
    with pytest.raises(StateError):
        service.confirm_bitcoin(escrow_id, first.txid, 1)


def test_rapid_create_cancel_and_expire_cycles() -> None:
    clock, _wallet, source, _store, _target, evidence, _utxo = btc.setup()
    service = EscrowService(clock=clock)
    for _ in range(25):
        terms = replace(source.terms, escrow_id=EscrowId.generate())
        escrow_id = service.create_bitcoin(terms)
        service.cancel_bitcoin(escrow_id, SignerId("buyer"))
        assert service.status(escrow_id) == "cancelled"
    for _ in range(10):
        terms = replace(
            source.terms,
            escrow_id=EscrowId.generate(),
            funding_deadline=clock.now() + timedelta(days=1),
            settlement_deadline=clock.now() + timedelta(days=30),
        )
        escrow_id = service.create_bitcoin(terms)
        clock.advance(days=2)
        service.expire_bitcoin(escrow_id)
        assert service.status(escrow_id) == "cancelled"


def test_maximum_evm_signer_set_is_accepted() -> None:
    owner_keys = tuple(keys.PrivateKey(bytes([i]) * 32) for i in range(1, 16))
    owners = tuple(
        EvmAddress.parse(key.public_key.to_checksum_address())
        for key in owner_keys
    )
    salt = b"\x45" * 32
    deployment = SafeDeployment(
        1,
        owners[0],
        owners[1],
        b"\x01\x02",
        owners[2],
        SafeVersion.V1_4_1,
    )
    safe = SafeAccount(
        deployment.predict_address(owners, 2, salt),
        1,
        owners,
        2,
        SafeVersion.V1_4_1,
        deployment,
    )
    signers = tuple(
        Signer(
            SignerId(f"s{i}"),
            Role.BUYER if i == 0 else Role.SELLER if i == 1 else Role.ARBITER,
            owner,
        )
        for i, owner in enumerate(owners)
    )
    clock = evm.ManualClock()
    terms = EscrowTerms.create(
        escrow_id=EscrowId.generate(),
        chain=EvmChain(1, "ethereum", safe),
        asset=NativeAsset(1),
        amount=10**18,
        signers=signers,
        threshold=2,
        buyer_payout=EvmPayout(owners[0], 1),
        seller_payout=EvmPayout(owners[1], 1),
        funding_deadline=clock.now() + timedelta(days=1),
        settlement_deadline=clock.now() + timedelta(days=30),
        confirmation_policy=ConfirmationPolicy(1, 1),
        fee_policy=FeePolicy(0, 0),
        deployment_salt=salt,
        release_policy=QuorumPolicy(2, tuple(s.signer_id for s in signers)),
        refund_policy=QuorumPolicy(2, tuple(s.signer_id for s in signers)),
        now=clock.now(),
    )
    service = EscrowService(clock=clock)
    escrow_id = service.create_evm(terms)
    service.fund_evm(
        escrow_id,
        SafeFundingEvidence(
            safe.address,
            1,
            NativeAsset(1),
            b"\x22" * 32,
            terms.amount,
            1,
            10,
        ),
        evm.context(clock),
    )
    proposal = service.propose_release_evm(
        escrow_id,
        SignerId("s0"),
        EvmReleaseParams(7),
    )
    assert proposal.plan.signing_hash
    assert service.status(escrow_id) == "release_pending"


@pytest.mark.parametrize("bad_value", [None, object(), b"\x00" * 64, "x"])
def test_monero_terms_canonical_fuzz_rejects_bad_shapes(bad_value: object) -> None:
    adapter = MoneroAdapter()
    canonical = _terms().to_canonical()
    canonical["multisig"] = bad_value
    with pytest.raises(EscrowError):
        adapter.terms_from_canonical(canonical)


@settings(
    max_examples=40,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    st.dictionaries(
        keys=st.sampled_from(
            [
                "chain",
                "multisig",
                "buyer_payout",
                "seller_payout",
                "amount",
                "fee_policy",
                "view_key_policy",
                "refund_mode",
                "unlock_time",
                "unlock_unit",
            ]
        ),
        values=st.recursive(
            st.none()
            | st.booleans()
            | st.integers()
            | st.text(max_size=20)
            | st.binary(max_size=32),
            lambda children: st.lists(children, max_size=3)
            | st.dictionaries(st.text(max_size=8), children, max_size=3),
            max_leaves=6,
        ),
        max_size=10,
    )
)
def test_monero_terms_canonical_random_mappings_never_crash(data: dict[str, object]) -> None:
    try:
        MoneroAdapter().terms_from_canonical(data)
    except EscrowError:
        pass
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"non-library exception {type(exc).__name__}: {exc}")


def test_rapid_fund_propose_abandon_cycles() -> None:
    service = EscrowService(clock=btc.ManualClock())
    for _ in range(10):
        _clock, _wallet, source, _store, _target, evidence, utxo = btc.setup()
        escrow_id = service.create_bitcoin(source.terms)
        service.fund_bitcoin(escrow_id, evidence)
        service.propose_release_bitcoin(
            escrow_id,
            SignerId("buyer"),
            btc.BtcReleaseParams((utxo,), 1500),
        )
        service.abandon_bitcoin(escrow_id, SignerId("buyer"))
        assert service.status(escrow_id) == "funded"


def test_store_tampering_detects_hash_break_but_not_rehashed_terms() -> None:
    clock, _wallet, source, _store, _target, _evidence_value, _utxo = btc.setup()
    service = EscrowService(clock=clock)
    escrow_id = service.create_bitcoin(source.terms)
    record = service.record(escrow_id)

    broken = replace(record, terms_hash=b"\x00" * 32)
    service.store._records[escrow_id.value] = broken  # type: ignore[attr-defined]
    with pytest.raises(StateError):
        service.load_bitcoin(escrow_id)

    service = EscrowService(clock=clock)
    escrow_id = service.create_bitcoin(source.terms)
    record = service.record(escrow_id)
    forged_terms = replace(
        record.terms,
        funding_deadline=record.terms.funding_deadline + timedelta(days=1),
    )
    forged = replace(
        record,
        terms=forged_terms,
        terms_hash=forged_terms.terms_hash,
    )
    service.store._records[escrow_id.value] = forged  # type: ignore[attr-defined]
    loaded = service.load_bitcoin(escrow_id)
    assert loaded.terms.funding_deadline == forged_terms.funding_deadline


def test_monero_malformed_context_key_image_and_approval_are_rejected() -> None:
    terms, _private, _key, image, plan = _pre_signed_setup()
    service = EscrowService(clock=btc.ManualClock())
    escrow_id = service.create_monero(terms)
    stale = EvidenceContext(
        _NOW,
        ChainTip(10, b"\x01" * 32, _NOW - timedelta(hours=2)),
    )
    with pytest.raises(EscrowError):
        service.fund_monero(
            escrow_id,
            _evidence(),
            stale,
            verifier=_FundingVerifier(),
        )
    service.fund_monero(
        escrow_id,
        _evidence(),
        _funding_context(),
        verifier=_FundingVerifier(),
    )
    wrong = replace(
        image,
        txid=b"\x99" * 32,
        output_index=7,
        unsigned_tx_hash=b"\x40" * 32,
    )
    with pytest.raises(EscrowError):
        service.propose_release_monero(
            escrow_id,
            SignerId("buyer"),
            MoneroReleaseParams(
                (wrong,),
                10,
                b"\x01" * 32,
                b"\x40" * 32,
                output_bindings=(
                    MoneroOutputBinding(b"\x20" * 32, b"\x21" * 32),
                ),
            ),
        )
    correct = replace(
        image,
        txid=b"\x02" * 32,
        output_index=0,
        unsigned_tx_hash=b"\x40" * 32,
    )
    service.propose_release_monero(
        escrow_id,
        SignerId("buyer"),
        MoneroReleaseParams(
            (correct,),
            10,
            b"\x01" * 32,
            b"\x40" * 32,
            output_bindings=(
                MoneroOutputBinding(b"\x20" * 32, b"\x21" * 32),
            ),
        ),
    )
    with pytest.raises(EscrowError):
        service.approve_monero(
            escrow_id,
            MoneroApproval(
                SignerId("buyer"),
                "bad",
                b"\x00" * 64,
                correct.key_image,
            ),
        )
    assert service.status(escrow_id) == "release_pending"


def test_mutated_bitcoin_approval_and_broadcast_fail_closed() -> None:
    clock, wallet, source, _store, _target, evidence, utxo = btc.setup()
    service = EscrowService(clock=clock)
    escrow_id = service.create_bitcoin(source.terms)
    service.fund_bitcoin(escrow_id, evidence)
    proposal = service.propose_release_bitcoin(
        escrow_id,
        SignerId("buyer"),
        btc.BtcReleaseParams((utxo,), 1500),
    )
    first = btc.sign(proposal.plan.psbt_base64, wallet.roots[0])
    bad = first[:-1] + ("A" if first[-1] != "A" else "B")
    with pytest.raises(EscrowError):
        service.approve_bitcoin(escrow_id, btc.PsbtApproval(bad))
    assert service.status(escrow_id) == "release_pending"
    second = btc.sign(proposal.plan.psbt_base64, wallet.roots[1])
    service.approve_bitcoin(escrow_id, btc.PsbtApproval(first))
    service.approve_bitcoin(escrow_id, btc.PsbtApproval(second))
    final = service.finalize_bitcoin(escrow_id)
    assert final.raw_tx is not None
    mutated = bytearray(final.raw_tx)
    mutated[-1] ^= 1
    with pytest.raises(EscrowError):
        service.mark_broadcast_bitcoin(
            escrow_id,
            BroadcastEvidence(final.txid, final.payload_hash, bytes(mutated)),
        )
    assert service.status(escrow_id) == "release_ready"


def test_shared_facade_concurrent_approvals_do_not_corrupt_state() -> None:
    clock, wallet, source, _store, _target, evidence, utxo = btc.setup()
    service = EscrowService(clock=clock)
    escrow_id = service.create_bitcoin(source.terms)
    service.fund_bitcoin(escrow_id, evidence)
    proposal = service.propose_release_bitcoin(
        escrow_id,
        SignerId("buyer"),
        btc.BtcReleaseParams((utxo,), 1500),
    )
    facade = service.load_bitcoin(escrow_id)
    signatures = (
        btc.sign(proposal.plan.psbt_base64, wallet.roots[0]),
        btc.sign(proposal.plan.psbt_base64, wallet.roots[1]),
    )

    def approve(signature: str) -> object:
        try:
            return facade.approve(btc.PsbtApproval(signature))
        except Exception as exc:  # noqa: BLE001
            return exc

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(approve, signatures))
    for signature in signatures:
        try:
            facade.approve(btc.PsbtApproval(signature))
        except EscrowError:
            pass
    assert facade.status.value == "release_ready"
    assert len(facade.record.approvals) == 2
