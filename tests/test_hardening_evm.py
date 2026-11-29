from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from functools import lru_cache

import pytest
from eth_keys import keys
from hypothesis import given, settings
from hypothesis import strategies as st

from multisig_escrow import (
    ConfirmationPolicy,
    EscrowId,
    EscrowTerms,
    FeePolicy,
    ProposalId,
    Role,
    SettlementError,
    SignatureError,
    Signer,
    SignerId,
    TermsError,
    ValidationError,
    VerificationError,
)
from multisig_escrow.evm import (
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
    SafeTx,
    SafeVersion,
    encode_exec_transaction,
    normalize_signature,
    recover_owner,
    verify_safe_transfer,
)
from multisig_escrow.facade import EvmAdapter, _wrapper
from multisig_escrow.fsm.tokens import _issue_approval
from multisig_escrow.store import MemoryStore
from tests import test_facade_evm as evm


class Clock:
    def __init__(self) -> None:
        self.time = datetime(2026, 1, 1, tzinfo=UTC)

    def now(self):
        return self.time

    def advance(self, **kwargs) -> None:
        self.time += timedelta(**kwargs)


def addresses(count: int) -> tuple[EvmAddress, ...]:
    out = []
    for index in range(count):
        raw = (index + 1).to_bytes(20, "big")
        out.append(EvmAddress.parse("0x" + raw.hex()))
    return tuple(out)


def make_keys(count: int):
    return tuple(keys.PrivateKey(bytes([index + 1]) * 32) for index in range(count))


def make_escrow(count: int, *, threshold: int | None = None):
    clock = Clock()
    private = make_keys(count)
    owners = tuple(
        EvmAddress.parse(key.public_key.to_checksum_address()) for key in private
    )
    salt = b"\x43" * 32
    deployment = SafeDeployment(
        1,
        evm.ADDRESSES[0],
        evm.ADDRESSES[1],
        b"\x01\x02",
        evm.ADDRESSES[2],
        SafeVersion.V1_4_1,
    )
    threshold_value = threshold or count
    safe = SafeAccount(
        deployment.predict_address(owners, threshold_value, salt),
        1,
        owners,
        threshold_value,
        SafeVersion.V1_4_1,
        deployment,
    )
    roles = [Role.BUYER, Role.SELLER] + [Role.SELLER] * (count - 2)
    ids = [SignerId(f"s{index}") for index in range(count)]
    terms = EscrowTerms.create(
        escrow_id=EscrowId.generate(),
        chain=EvmChain(1, "ethereum", safe),
        asset=NativeAsset(1),
        amount=10**18,
        signers=tuple(
            Signer(signer_id, role, owner)
            for signer_id, role, owner in zip(ids, roles, owners, strict=True)
        ),
        threshold=threshold or count,
        buyer_payout=EvmPayout(owners[0], 1),
        seller_payout=EvmPayout(owners[1], 1),
        funding_deadline=clock.now() + timedelta(days=1),
        settlement_deadline=clock.now() + timedelta(days=30),
        confirmation_policy=ConfirmationPolicy(1, 1),
        fee_policy=FeePolicy(0, 0),
        deployment_salt=salt,
        now=clock.now(),
    )
    store = MemoryStore()
    escrow = EvmEscrow.create(terms, store=store, clock=clock)
    escrow.fund(
        SafeFundingEvidence(safe.address, 1, terms.asset, b"\x22" * 32, terms.amount, 1, 10),
        evm.context(clock),
    )
    clock.advance(hours=1)
    return clock, private, escrow, store


def test_max_owners_and_threshold() -> None:
    owners = addresses(1000)
    safe = SafeAccount(owners[0], 1, owners, 15, SafeVersion.V1_4_1)
    assert len(safe.owners) == 1000
    with pytest.raises(ValidationError):
        SafeAccount(owners[0], 1, owners + (owners[1],), 15, SafeVersion.V1_4_1)
    with pytest.raises(ValidationError):
        SafeAccount(owners[0], 1, owners, 1001, SafeVersion.V1_4_1)
    with pytest.raises(ValidationError):
        SafeAccount(owners[0], 1, owners, 1, SafeVersion.V1_4_1)


def test_max_signers_release() -> None:
    clock, private, escrow, store = make_escrow(15)
    proposal = escrow.propose_release(SignerId("s0"), EvmReleaseParams(7))
    digest = proposal.plan.signing_hash
    for key in private:
        escrow.approve(SafeApproval(key.sign_msg_hash(digest).to_bytes()))
    assert escrow.status.value == "release_ready"
    final = escrow.finalize()
    assert final.calldata is not None
    assert len(final.calldata) > 1000


def test_max_signers_refund() -> None:
    clock, private, escrow, store = make_escrow(15)
    proposal = escrow.propose_refund(SignerId("s1"), EvmRefundParams(8))
    digest = proposal.plan.signing_hash
    for key in private:
        escrow.approve(SafeApproval(key.sign_msg_hash(digest).to_bytes()))
    assert escrow.status.value == "refund_ready"
    assert escrow.finalize().action.value == "refund"


def test_calldata_and_signature_limits() -> None:
    address = addresses(1)[0]
    tx = SafeTx(address, 0, b"\x00" * (64 * 1024))
    assert len(tx.data) == 64 * 1024
    with pytest.raises(ValidationError):
        SafeTx(address, 0, b"\x00" * (64 * 1024 + 1))

    signature = b"\x01" * 32 + b"\x01" * 32 + b"\x1b"
    assert len(encode_exec_transaction(SafeTx(address, 1, b""), signature * 1000)) > 65_000
    with pytest.raises(SignatureError):
        encode_exec_transaction(SafeTx(address, 1, b""), signature * 1001)
    with pytest.raises(ValidationError):
        encode_exec_transaction(SafeTx(address, 1, b""), [signature] * 1001)
    with pytest.raises(ValidationError):
        encode_exec_transaction(SafeTx(address, 0, b"\x00" * 4), signature)


def test_evm_adapter_binds_tokens() -> None:
    clock, private, escrow, store = make_escrow(2)
    proposal = escrow.propose_release(SignerId("s0"), EvmReleaseParams(7))
    wrapper = _wrapper(escrow.record.proposal)
    digest = proposal.plan.signing_hash
    signatures = [key.sign_msg_hash(digest).to_bytes() for key in private]
    hashes = [hashlib.sha256(signature).digest() for signature in signatures]
    adapter = EvmAdapter()

    def token(index: int, **changes):
        values = {
            "escrow_id": escrow.terms.escrow_id,
            "terms_hash": escrow.terms_hash,
            "proposal_id": wrapper.proposal_id,
            "signer_id": SignerId(f"s{index}"),
            "payload_hash": wrapper.payload_hash,
            "signature_hash": hashes[index],
            "terms": escrow.terms,
        }
        values.update(changes)
        return _issue_approval(**values)

    good = (token(0), token(1))
    assert adapter.finalize(wrapper, good, tuple(signatures), escrow.terms).calldata

    for bad in (
        token(0, escrow_id=EscrowId.generate()),
        token(0, terms_hash=b"\x00" * 32),
        token(0, proposal_id=ProposalId(b"\x99" * 32)),
        token(0, payload_hash=b"\x00" * 32),
    ):
        with pytest.raises(SignatureError):
            adapter.finalize(wrapper, (bad,), (signatures[0],), escrow.terms)

    with pytest.raises(SettlementError):
        adapter.finalize(wrapper, (), tuple(signatures), escrow.terms)
    with pytest.raises(SettlementError):
        adapter.finalize(wrapper, good, (), escrow.terms)
    with pytest.raises(SignatureError):
        adapter.finalize(wrapper, good, (signatures[0], signatures[0]), escrow.terms)
    with pytest.raises(SignatureError):
        adapter.finalize(wrapper, (token(0),), (signatures[0],), escrow.terms)
    wrong_hash = token(0, signature_hash=b"\x00" * 32)
    with pytest.raises(SignatureError):
        adapter.finalize(wrapper, (wrong_hash,), (signatures[0],), escrow.terms)
    with pytest.raises(TermsError):
        adapter.finalize(wrapper, good, (signatures[0], object()), escrow.terms)
    crossed = token(1, signature_hash=hashes[0])
    with pytest.raises(SignatureError):
        adapter.finalize(wrapper, (crossed,), (signatures[0],), escrow.terms)


def test_signature_and_calldata_are_total() -> None:
    clock, private, escrow, store = make_escrow(2)
    proposal = escrow.propose_release(SignerId("s0"), EvmReleaseParams(7))
    plan = proposal.plan.chain_payload
    digest = proposal.plan.signing_hash
    signatures = [key.sign_msg_hash(digest).to_bytes() for key in private]
    for signature in signatures:
        escrow.approve(SafeApproval(signature))
    calldata = escrow.finalize().calldata
    assert calldata is not None
    verify_safe_transfer(plan, calldata, signatures)

    for offset in range(0, len(calldata), max(1, len(calldata) // 50)):
        mutated = calldata[:offset] + bytes([calldata[offset] ^ 1]) + calldata[offset + 1 :]
        with pytest.raises((VerificationError, SignatureError)):
            verify_safe_transfer(plan, mutated, signatures)

    for truncation in (0, 1, 3, 4, 10, len(calldata) // 2, len(calldata) - 1):
        with pytest.raises((VerificationError, SignatureError)):
            verify_safe_transfer(plan, calldata[:truncation], signatures)


@settings(max_examples=250, deadline=None)
@given(st.binary(min_size=65, max_size=65))
def test_signature_parser_is_total(raw: bytes) -> None:
    try:
        normalize_signature(raw)
        recover_owner(b"\x11" * 32, raw)
    except SignatureError:
        pass


@lru_cache(maxsize=1)
def fuzz_plan():
    clock, private, escrow, store = make_escrow(2)
    proposal = escrow.propose_release(SignerId("s0"), EvmReleaseParams(7))
    return proposal.plan.chain_payload


@settings(max_examples=120, deadline=None)
@given(st.binary(max_size=6000))
def test_calldata_parser_is_total(raw: bytes) -> None:
    try:
        verify_safe_transfer(fuzz_plan(), raw)
    except (VerificationError, SignatureError):
        pass


def test_rlp_decoder_has_a_depth_limit() -> None:
    from multisig_escrow.evm.verify import _rlp_item

    raw = b"\xc1" * 100 + b"\xc0"
    with pytest.raises(VerificationError):
        _rlp_item(raw, 0)
