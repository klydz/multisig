from __future__ import annotations

from dataclasses import replace

import pytest
from embit.psbt import PSBT

from multisig_escrow import (
    BroadcastEvidence,
    DisputePolicy,
    EscrowRecord,
    QuorumPolicy,
    SignatureError,
    SignerId,
    StateError,
    Status,
    TermsError,
    ValidationError,
    VerificationError,
)
from multisig_escrow.bitcoin import BtcReleaseParams, verify_psbt
from multisig_escrow.bitcoin.finalize import finalize_psbt
from multisig_escrow.bitcoin.verify import _approver_keys, _check_signatures
from multisig_escrow.core.codec import canonical_json, strict_loads
from multisig_escrow.evm import (
    Erc20Asset,
    EvmAddress,
    EvmEscrow,
    EvmReleaseParams,
    SafeAccount,
    SafeApproval,
    SafeDeployment,
    SafeFundingEvidence,
    SafeVersion,
)
from multisig_escrow.evm.verify import _outer_data, _rlp_item
from multisig_escrow.facade import (
    BitcoinAdapter,
    EvmAdapter,
    _state_bytes,
    _state_hex,
    _state_time,
    _wrapper,
)
from multisig_escrow.fsm.machine import _arbiter_ok
from multisig_escrow.fsm.serialize import _bool, _bytes_field, _policy
from multisig_escrow.store import MemoryStore
from tests import fsm_fakes
from tests import test_facade_bitcoin as btc
from tests import test_facade_evm as evm


def test_serialize_optional_and_bad_helpers() -> None:
    with pytest.raises(ValidationError):
        _bytes_field("0", "raw")
    with pytest.raises(ValidationError):
        _bytes_field("zz", "raw")
    with pytest.raises(ValidationError):
        _bool(1, "flag")
    with pytest.raises(ValidationError):
        _policy({"threshold": 2, "allowed": []}, "recovery")
    with pytest.raises(ValidationError):
        _state_bytes({"$bytes": "0"}, "x")
    with pytest.raises(ValidationError):
        _state_time({"$time": "bad"}, "x")


def test_bitcoin_canonical_timelock_and_payload() -> None:
    clock, wallet, escrow, store, target, evidence, utxo = btc.setup(timelock=True)
    adapter = BitcoinAdapter()
    terms = adapter.terms_from_canonical(strict_loads(canonical_json(escrow.terms.to_canonical())))
    assert terms == escrow.terms
    escrow.fund(evidence)
    clock.advance(days=31)
    escrow.expire()
    proposal = escrow.propose_refund(
        SignerId("buyer"),
        btc.BtcRefundParams(
            (utxo,),
            1500,
            btc.SettlementPath.TIMELOCK,
            btc.TimelockMaturity(1),
        ),
    )
    payload = strict_loads(canonical_json(proposal.plan.chain_payload.to_canonical()))
    assert adapter.chain_payload_from_canonical(payload)
    payload["required_approvers"] = None
    payload["approver_threshold"] = None
    assert adapter.chain_payload_from_canonical(payload)
    payload["psbt"] = btc.funded()[0] and payload["psbt"]
    with pytest.raises(ValidationError):
        adapter.chain_payload_from_canonical(
            {**payload, "psbt": "bad"}
        )
    with pytest.raises(ValidationError):
        adapter.chain_payload_from_canonical({**payload, "tx": "00"})
    bad_policy = {**payload["policy"], "signers": 1}
    with pytest.raises(ValidationError):
        adapter.chain_payload_from_canonical({**payload, "policy": bad_policy})
    from embit.transaction import Transaction

    raw = Transaction.parse(bytes.fromhex(payload["tx"]))
    raw.vout[0].value += 1
    with pytest.raises(ValidationError):
        adapter.chain_payload_from_canonical(
            {**payload, "tx": raw.serialize().hex()}
        )


def test_evm_canonical_erc20_and_deployment() -> None:
    clock = evm.ManualClock()
    owners = evm.ADDRESSES
    deployment = SafeDeployment(
        1,
        evm.ADDRESSES[0],
        evm.ADDRESSES[1],
        b"\x01\x02",
        evm.ADDRESSES[2],
        SafeVersion.V1_4_1,
    )
    salt = b"\x44" * 32
    safe = SafeAccount(
        deployment.predict_address(owners, 2, salt),
        1,
        owners,
        2,
        SafeVersion.V1_4_1,
        deployment,
    )
    assert safe.to_canonical()["deployment"] is not None
    terms = evm.terms(
        asset=Erc20Asset(1, evm.TOKEN, "USDC", 6),
        safe=safe,
        salt=salt,
    )
    adapter = EvmAdapter()
    loaded = adapter.terms_from_canonical(strict_loads(canonical_json(terms.to_canonical())))
    assert loaded == terms
    escrow = EvmEscrow.create(terms, store=MemoryStore(), clock=clock)
    escrow.fund(
        SafeFundingEvidence(
            safe.address,
            1,
            terms.asset,
            b"\x22" * 32,
            terms.amount,
            1,
            10,
        ),
        evm.context(clock),
    )
    clock.advance(hours=1)
    proposal = escrow.propose_release(SignerId("buyer"), EvmReleaseParams(7))
    payload = strict_loads(canonical_json(proposal.plan.chain_payload.to_canonical()))
    payload["required_owners"] = None
    payload["approver_threshold"] = None
    payload["arbiter_owners"] = None
    assert adapter.chain_payload_from_canonical(payload)
    payload["required_owners"] = 1
    with pytest.raises(ValidationError):
        adapter.chain_payload_from_canonical(payload)


def test_evm_finalize_fault_branches() -> None:
    clock, escrow, store = evm.create()
    terms = replace(
        escrow.terms,
        release_policy=QuorumPolicy(
            2, (SignerId("buyer"), SignerId("seller"), SignerId("arbiter"))
        ),
    )
    escrow = EvmEscrow.create(terms, store=MemoryStore(), clock=clock)
    escrow.fund(
        SafeFundingEvidence(
            terms.chain.safe.address,
            1,
            terms.asset,
            b"\x22" * 32,
            terms.amount,
            1,
            10,
        ),
        evm.context(clock),
    )
    clock.advance(hours=1)
    proposal = escrow.propose_release(SignerId("buyer"), EvmReleaseParams(7))
    digest = proposal.plan.signing_hash
    for key in evm.KEYS[:2]:
        escrow.approve(SafeApproval(key.sign_msg_hash(digest).to_bytes()))
    tokens = tuple(escrow._approval_tokens.values())
    payloads = tuple(escrow._payloads.values())
    wrapper = _wrapper(escrow.record.proposal)
    with pytest.raises(TermsError):
        EvmAdapter().finalize(wrapper, tokens, (object(), object()), terms)
    with pytest.raises(SignatureError):
        EvmAdapter().finalize(wrapper, tokens[:1], payloads[:1], terms)
    with pytest.raises(SignatureError):
        EvmAdapter().finalize(wrapper, tokens, payloads[:1], terms)


def test_bitcoin_finalize_policy_invalid_branches() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    proposal = escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    signed = btc.sign(proposal.plan.psbt_base64, wallet.roots[0])
    plan = proposal.plan.chain_payload
    with pytest.raises(VerificationError):
        finalize_psbt(
            plan,
            signed,
            required_approvers=frozenset((SignerId("buyer"),)),
            approver_threshold=0,
        )
    with pytest.raises(VerificationError):
        finalize_psbt(
            plan,
            signed,
            required_approvers=frozenset((SignerId("ghost"),)),
            approver_threshold=1,
        )


def test_state_hex_and_terms_decoder_edges() -> None:
    with pytest.raises(ValidationError):
        _state_hex("0", "x")
    with pytest.raises(ValidationError):
        _state_hex("0A", "x")
    with pytest.raises(ValidationError):
        _state_hex("zz", "x")
    clock, wallet, escrow, store, target, evidence, utxo = btc.setup()
    adapter = BitcoinAdapter()
    terms = strict_loads(canonical_json(escrow.terms.to_canonical()))
    terms["signers"][0]["key"]["network"] = 1
    with pytest.raises(ValidationError):
        adapter.terms_from_canonical(terms)
    terms = strict_loads(canonical_json(escrow.terms.to_canonical()))
    terms["release_policy"]["signers"] = 1
    with pytest.raises(ValidationError):
        adapter.terms_from_canonical(terms)


def test_serialize_null_sections_and_approvals() -> None:
    draft = EscrowRecord.new(fsm_fakes.base_terms(), fsm_fakes.NOW)
    quiet = _TermsOnly(draft.terms)
    assert EscrowRecord.from_json(draft.to_json(), quiet) == draft

    ready = fsm_fakes.ready()
    assert ready.proposal is not None
    concrete = _Payload()
    ready = replace(ready, proposal=replace(ready.proposal, chain_payload=concrete))
    loaded = EscrowRecord.from_json(ready.to_json(), _DummyPayload(ready.terms))
    assert loaded.status is ready.status
    assert loaded.approvals == ready.approvals
    with pytest.raises(ValidationError):
        EscrowRecord.from_json(ready.to_json(), _TermsOnly(ready.terms))

    released = fsm_fakes.released()
    assert released.settlement is not None
    settlement = replace(released.settlement, policy=None, approver_ids=())
    released = replace(released, settlement=settlement)
    with pytest.raises(StateError):
        EscrowRecord.from_json(released.to_json(), _DummyPayload(released.terms))


def test_invariant_callable_hashes_and_disabled_arbiter() -> None:
    record = fsm_fakes.pending()
    assert record.proposal is not None
    digest = record.proposal.payload_hash
    payload = _HashPayload(digest)
    broken = replace(record, proposal=replace(record.proposal, chain_payload=payload))
    from multisig_escrow.fsm import check

    check(broken)
    policy = DisputePolicy(True, True, (SignerId("arbiter"),))
    object.__setattr__(policy, "arbiter_required", False)
    terms = replace(record.terms, dispute_policy=policy)
    assert _arbiter_ok(replace(record, terms=terms), Status.DISPUTED) is True


def test_evm_rlp_edges_and_typed_transactions() -> None:
    data = b"\x6a\x76\x12\x02" + b"\x00" * 4
    safe = EvmAddress.parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    for raw in (
        b"",
        b"\x83ab",
        b"\xb8\x38abc",
        b"\xc3\x80",
        b"\xc1\x81\x00",
        b"\xf8\x38abc",
        b"\xf8\x38\xb8\x39" + b"\x00" * 58,
    ):
        with pytest.raises(VerificationError):
            _rlp_item(raw, 0)
    to = safe.to_bytes()
    type1 = _rlp([1, 0, 1, 21_000, to, 0, data, [], 0, 0, 0])
    type2 = _rlp([2, 0, 1, 21_000, 0, to, 0, data, [], 0, 0, 0])
    assert _outer_data(b"\x01" + type1, safe) == data
    assert _outer_data(b"\x02" + type2, safe) == data


def test_bitcoin_policy_and_psbt_fee_edges() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    proposal = escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    signed = btc.sign(proposal.plan.psbt_base64, wallet.roots[0])
    plan = proposal.plan.chain_payload
    with pytest.raises(VerificationError):
        verify_psbt(signed, replace(plan, fee=plan.fee + 1))
    with pytest.raises(VerificationError):
        _check_signatures(PSBT.from_base64(signed), plan, {b"\x02" * 33})
    signers = tuple(
        replace(signer, signer_id=None) if index == 0 else signer
        for index, signer in enumerate(plan.policy.signers)
    )
    policy = replace(plan.policy, signers=signers)
    mapping, known = _approver_keys(
        replace(plan, policy=policy),
        frozenset((plan.policy.signers[1].signer_id,)),  # type: ignore[arg-type]
    )
    assert mapping
    assert len(known) == len(plan.policy.signers) - 1


def test_evm_broadcast_execution_log_edges() -> None:
    from eth_abi.abi import encode

    clock, ev, store, proposal = evm.ready()
    final = ev.finalize()
    wrapper = _wrapper(ev.record.proposal)
    evidence = BroadcastEvidence(
        b"\x33" * 32,
        final.payload_hash,
        raw_tx=final.calldata,
    )
    proof = EvmAdapter().verify_broadcast(wrapper, evidence, ev.terms)
    assert proof.raw_tx == final.calldata
    wrong = encode(("bytes32", "uint256"), [b"\x00" * 32, 0])
    with pytest.raises(VerificationError):
        EvmAdapter().verify_broadcast(
            wrapper,
            BroadcastEvidence(
                b"\x33" * 32,
                final.payload_hash,
                safe_execution_log=wrong,
            ),
            ev.terms,
        )


class _TermsOnly:
    def __init__(self, terms):
        self.terms = terms

    def terms_from_canonical(self, value):
        return self.terms


class _DummyPayload(_TermsOnly):
    def validate_terms(self, terms):
        return None

    def chain_payload_from_canonical(self, value):
        return {}


class _Payload:
    def to_canonical(self):
        return {}


class _HashPayload:
    def __init__(self, digest):
        self.digest = digest

    def payload_hash(self):
        return self.digest

    def signing_hash(self):
        return self.digest


def _rlp(value):
    if isinstance(value, list):
        body = b"".join(_rlp(item) for item in value)
        if len(body) <= 55:
            return bytes([0xC0 + len(body)]) + body
        size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
        return bytes([0xF7 + len(size)]) + size + body
    if isinstance(value, int):
        value = b"" if value == 0 else value.to_bytes((value.bit_length() + 7) // 8, "big")
    if len(value) == 1 and value[0] < 0x80:
        return value
    if len(value) <= 55:
        return bytes([0x80 + len(value)]) + value
    size = len(value).to_bytes((len(value).bit_length() + 7) // 8, "big")
    return bytes([0xB7 + len(size)]) + size + value
