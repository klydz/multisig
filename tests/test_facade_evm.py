from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest
from eth_abi.abi import decode
from eth_keys import keys

from multisig_escrow import (
    BroadcastEvidence,
    ChainTip,
    ConfirmationPolicy,
    EscrowId,
    EscrowTerms,
    EvidenceContext,
    Role,
    SettlementAction,
    Signer,
    SignerId,
    Status,
)
from multisig_escrow.core import (
    FeePolicy,
    SettlementError,
    SignatureError,
    StateError,
    TermsError,
    TransitionError,
    VerificationError,
)
from multisig_escrow.evm import (
    Erc20Asset,
    EvmAddress,
    EvmChain,
    EvmEscrow,
    EvmPayout,
    EvmRefundParams,
    EvmReleaseParams,
    NativeAsset,
    SafeAccount,
    SafeApproval,
    SafeDeployment,
    SafeFundingEvidence,
    SafeVersion,
    encode_erc20_transfer,
)
from multisig_escrow.evm.verify import EXECUTION_SUCCESS_TOPIC
from multisig_escrow.store import MemoryStore, StoreConflictError


@dataclass
class ManualClock:
    time: datetime = datetime(2026, 1, 1, tzinfo=UTC)

    def now(self) -> datetime:
        return self.time

    def advance(self, **kwargs: int) -> None:
        self.time += timedelta(**kwargs)


KEYS = tuple(keys.PrivateKey(bytes([i]) * 32) for i in (1, 2, 3))
OUTSIDER = keys.PrivateKey(bytes([4]) * 32)
ADDRESSES = tuple(
    EvmAddress.parse(key.public_key.to_checksum_address()) for key in KEYS
)
TOKEN = EvmAddress.parse("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
SAFE_SALT = b"\x42" * 32
SAFE_DEPLOYMENT = SafeDeployment(
    1,
    EvmAddress.parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"),
    EvmAddress.parse("0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"),
    b"\x60\x00",
    EvmAddress.parse("0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB"),
    SafeVersion.V1_4_1,
)
SAFE_ADDRESS = SAFE_DEPLOYMENT.predict_address(ADDRESSES, 2, SAFE_SALT)
DEFAULT_SAFE = SafeAccount(
    SAFE_ADDRESS,
    1,
    ADDRESSES,
    2,
    SafeVersion.V1_4_1,
    SAFE_DEPLOYMENT,
)


def context(clock: ManualClock, height: int = 20) -> EvidenceContext:
    return EvidenceContext(
        clock.now(),
        ChainTip(height, b"\x01" * 32, clock.now()),
    )


def terms(asset=None, safe=None, buyers=None, salt=None):
    clock = ManualClock()
    salt = SAFE_SALT if salt is None else salt
    safe = safe or DEFAULT_SAFE
    roles = (Role.BUYER, Role.SELLER, Role.ARBITER)
    ids = ("buyer", "seller", "arbiter")
    signers = tuple(
        Signer(SignerId(signer_id), role, address)
        for signer_id, role, address in zip(ids, roles, ADDRESSES, strict=True)
    )
    return EscrowTerms.create(
        escrow_id=EscrowId.generate(),
        chain=EvmChain(1, "ethereum", safe, frozenset({TOKEN})),
        asset=asset or NativeAsset(1),
        amount=10**18 if asset is None else 123_456,
        signers=signers,
        threshold=2,
        buyer_payout=buyers[0] if buyers else EvmPayout(ADDRESSES[0], 1),
        seller_payout=buyers[1] if buyers else EvmPayout(ADDRESSES[1], 1),
        funding_deadline=clock.now() + timedelta(days=1),
        settlement_deadline=clock.now() + timedelta(days=30),
        confirmation_policy=ConfirmationPolicy(1, 1),
        fee_policy=FeePolicy(0, 0),
        deployment_salt=salt,
        now=clock.now(),
    )


def create(asset=None, safe=None):
    clock = ManualClock()
    item = terms(asset=asset, safe=safe)
    store = MemoryStore()
    escrow = EvmEscrow.create(item, store=store, clock=clock)
    return clock, escrow, store


def funded(asset=None):
    clock, escrow, store = create(asset=asset)
    amount = escrow.terms.amount
    evidence = SafeFundingEvidence(
        escrow.terms.chain.safe.address,
        1,
        escrow.terms.asset,
        b"\x22" * 32,
        amount,
        1,
        10,
    )
    escrow.fund(evidence, context(clock))
    clock.advance(hours=1)
    return clock, escrow, store


def ready(asset=None, nonce: int = 7):
    clock, escrow, store = funded(asset=asset)
    proposal = escrow.propose_release(
        SignerId("buyer"),
        EvmReleaseParams(nonce),
    )
    digest = proposal.plan.signing_hash
    escrow.approve(SafeApproval(KEYS[0].sign_msg_hash(digest).to_bytes()))
    escrow.approve(SafeApproval(KEYS[1].sign_msg_hash(digest).to_bytes()))
    return clock, escrow, store, proposal


def test_evm_native_release_happy_path() -> None:
    clock, escrow, store, proposal = ready()
    final = escrow.finalize()
    assert final.action is SettlementAction.RELEASE
    assert final.outer_to == escrow.terms.chain.safe.address.value
    assert final.outer_value == 0
    assert final.calldata is not None
    assert final.calldata[:4].hex() == "6a761202"
    assert final.calldata_hex == final.calldata.hex()
    assert final.fee == 0
    clock.advance(hours=1)
    escrow.mark_broadcast(
        BroadcastEvidence(
            b"\x33" * 32,
            final.payload_hash,
            safe_execution_log=EXECUTION_SUCCESS_TOPIC + final.payload_hash + b"\x00" * 32,
        )
    )
    assert escrow.status is Status.RELEASE_BROADCAST
    clock.advance(hours=1)
    escrow.confirm(b"\x33" * 32, 1)
    assert escrow.status is Status.RELEASED
    assert store.load(escrow.terms.escrow_id) == escrow.record
    assert proposal.summary().safe_tx_hash == final.payload_hash.hex()


def test_evm_erc20_release() -> None:
    clock, escrow, store = funded(Erc20Asset(1, TOKEN, "USDC", 6))
    proposal = escrow.propose_release(SignerId("buyer"), EvmReleaseParams(8))
    digest = proposal.plan.signing_hash
    escrow.approve(SafeApproval(KEYS[0].sign_msg_hash(digest).to_bytes()))
    escrow.approve(SafeApproval(KEYS[1].sign_msg_hash(digest).to_bytes()))
    final = escrow.finalize()
    assert final.calldata is not None
    fields = decode(
        (
            "address",
            "uint256",
            "bytes",
            "uint8",
            "uint256",
            "uint256",
            "uint256",
            "address",
            "address",
            "bytes",
        ),
        final.calldata[4:],
    )
    assert EvmAddress.parse(fields[0]) == TOKEN
    assert fields[1] == 0
    assert fields[2] == encode_erc20_transfer(ADDRESSES[1], 123_456)
    assert fields[3] == 0


def test_evm_refund() -> None:
    clock, escrow, store = funded()
    proposal = escrow.propose_refund(SignerId("buyer"), EvmRefundParams(9))
    digest = proposal.plan.signing_hash
    escrow.approve(SafeApproval(KEYS[0].sign_msg_hash(digest).to_bytes()))
    escrow.approve(SafeApproval(KEYS[1].sign_msg_hash(digest).to_bytes()))
    final = escrow.finalize()
    assert final.action is SettlementAction.REFUND
    assert proposal.action is SettlementAction.REFUND


def test_evm_bad_approval_and_state() -> None:
    clock, escrow, store = funded()
    proposal = escrow.propose_release(SignerId("buyer"), EvmReleaseParams(7))
    with pytest.raises(StateError):
        escrow.finalize()
    outsider = OUTSIDER.sign_msg_hash(proposal.plan.signing_hash).to_bytes()
    with pytest.raises(SignatureError):
        escrow.approve(SafeApproval(outsider))
    with pytest.raises(SignatureError):
        escrow.approve(b"\x00" * 65)
    valid = SafeApproval(KEYS[0].sign_msg_hash(proposal.plan.signing_hash).to_bytes())
    escrow.approve(valid)
    revision = escrow.record.revision
    assert escrow.approve(valid).revision == revision


def test_evm_broadcast_and_confirm_errors() -> None:
    clock, escrow, store, proposal = ready()
    final = escrow.finalize()
    with pytest.raises(VerificationError):
        escrow.mark_broadcast(
            BroadcastEvidence(
                b"\x33" * 32,
                final.payload_hash,
                safe_execution_log=b"\x00" * 32,
            )
        )
    with pytest.raises(SettlementError):
        escrow.mark_broadcast(
            BroadcastEvidence(b"\x33" * 32, b"\x00" * 32, safe_execution_log=b"\x00" * 32)
        )
    escrow.mark_broadcast(
        BroadcastEvidence(
            b"\x33" * 32,
            final.payload_hash,
            safe_execution_log=EXECUTION_SUCCESS_TOPIC + final.payload_hash + b"\x00" * 32,
        )
    )
    with pytest.raises(TransitionError):
        escrow.confirm(b"\x44" * 32, 1)


def test_evm_term_validation() -> None:
    from multisig_escrow.facade import EvmAdapter

    other = EvmPayout(ADDRESSES[0], 2)
    with pytest.raises(TermsError):
        terms(buyers=(other, EvmPayout(ADDRESSES[1], 1)))
    bad_safe = SafeAccount(
        ADDRESSES[0],
        1,
        (ADDRESSES[0], ADDRESSES[1]),
        2,
        SafeVersion.V1_4_1,
    )
    with pytest.raises(TermsError):
        EvmAdapter().validate_terms(terms(safe=bad_safe))
    wrong_address = SafeAccount(
        ADDRESSES[0],
        1,
        ADDRESSES,
        2,
        SafeVersion.V1_4_1,
        SAFE_DEPLOYMENT,
    )
    with pytest.raises(TermsError):
        EvmAdapter().validate_terms(terms(safe=wrong_address))
    EvmAdapter().validate_terms(terms())
    with pytest.raises(TermsError):
        EvmAdapter().validate_terms(
            terms(asset=Erc20Asset(2, TOKEN, "USDC", 6))
        )
    with pytest.raises(TermsError):
        EvmAdapter().validate_terms(
            terms(asset=Erc20Asset(1, ADDRESSES[2], "OTHER", 18))
        )


def test_evm_load_conflict_and_summary() -> None:
    clock, escrow, store = create()
    loaded = EvmEscrow.load(escrow.terms.escrow_id, store=store, clock=clock)
    assert loaded.status is Status.DRAFT
    assert loaded.summary().revision == 0
    with pytest.raises(StoreConflictError):
        EvmEscrow.create(escrow.terms, store=store, clock=clock)
