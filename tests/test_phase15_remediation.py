from __future__ import annotations

import json
from dataclasses import replace

import pytest
from embit import ec
from embit.psbt import PSBT
from embit.script import Script

from multisig_escrow import (
    BroadcastEvidence,
    DisputePolicy,
    EscrowRecord,
    FeePolicy,
    FundingError,
    PolicyError,
    QuorumPolicy,
    SignatureError,
    SignerId,
    StateError,
    Status,
    TermsError,
    ValidationError,
    VerificationError,
)
from multisig_escrow.bitcoin import (
    BitcoinEscrow,
    BtcReleaseParams,
    PsbtApproval,
    verify_psbt,
)
from multisig_escrow.core.protocol import ChainReader
from multisig_escrow.evm import (
    EvmEscrow,
    EvmReleaseParams,
    NativeAsset,
    SafeApproval,
    SafeFundingEvidence,
    verify_safe_transfer,
)
from multisig_escrow.evm.verify import EXECUTION_SUCCESS_TOPIC
from multisig_escrow.facade import BitcoinAdapter, EvmAdapter, _wrapper
from multisig_escrow.fsm import check
from multisig_escrow.fsm.events import Cancel
from multisig_escrow.fsm.serialize import SCHEMA_VERSION
from multisig_escrow.store import MemoryStore
from tests import test_facade_bitcoin as btc
from tests import test_facade_evm as evm


def _btc_signed(proposal, wallet, roots=2):
    psbt = PSBT.from_base64(proposal.plan.psbt_base64)
    for root in wallet.roots[:roots]:
        psbt.sign_with(root)
    return psbt


def test_psbt_typed_fields_are_rejected() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    proposal = escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    base = _btc_signed(proposal, wallet)
    for field, value in (
        ("redeem_script", Script(b"\x51")),
        ("witness_script", Script(b"\x51")),
    ):
        psbt = PSBT.from_base64(base.to_base64())
        setattr(psbt.outputs[0], field, value)
        with pytest.raises(VerificationError):
            verify_psbt(psbt.to_base64(), proposal.plan.chain_payload)
    psbt = PSBT.from_base64(base.to_base64())
    psbt.inputs[0].taproot_internal_key = ec.PublicKey.parse(wallet.policy.signers[0].public_key())
    with pytest.raises(VerificationError):
        verify_psbt(psbt.to_base64(), proposal.plan.chain_payload)


def test_psbt_policy_context_quorum() -> None:
    ids = (SignerId("buyer"), SignerId("seller"), SignerId("arbiter"))
    clock, wallet, escrow, store, target, utxo = btc.funded(release_policy=QuorumPolicy(3, ids))
    proposal = escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    signed = _btc_signed(proposal, wallet).to_base64()
    policy = verify_psbt(signed, proposal.plan.chain_payload)
    assert policy.quorum is False
    assert policy.policy_quorum is False
    explicit = verify_psbt(
        signed,
        proposal.plan.chain_payload,
        required_approvers=frozenset(ids),
        approver_threshold=3,
    )
    assert explicit.quorum is False


def test_psbt_arbiter_context() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    escrow.open_dispute(SignerId("buyer"), b"\x44" * 32)
    proposal = escrow.propose_release(SignerId("seller"), BtcReleaseParams((utxo,), 1500))
    signed = _btc_signed(proposal, wallet).to_base64()
    result = verify_psbt(
        signed,
        proposal.plan.chain_payload,
        required_approvers=frozenset((SignerId("buyer"), SignerId("seller"), SignerId("arbiter"))),
        approver_threshold=2,
        arbiter_required=True,
        arbiter_ids=frozenset((SignerId("arbiter"),)),
    )
    assert result.quorum is False


def test_bitcoin_finalize_policy_context() -> None:
    ids = (SignerId("buyer"), SignerId("seller"), SignerId("arbiter"))
    clock, wallet, escrow, store, target, utxo = btc.funded(release_policy=QuorumPolicy(3, ids))
    proposal = escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    for root in wallet.roots[:2]:
        escrow.approve(PsbtApproval(btc.sign(proposal.plan.psbt_base64, root)))
    tokens = tuple(escrow._approval_tokens.values())
    payloads = tuple(escrow._payloads.values())
    with pytest.raises(SignatureError):
        BitcoinAdapter().finalize(
            _wrapper(escrow.record.proposal),
            tokens,
            payloads,
            escrow.terms,
        )


def test_evm_funding_asset_binding() -> None:
    base = evm.terms()
    native = replace(base, amount=10**18, asset=NativeAsset(1))
    erc = replace(
        base,
        escrow_id=__import__("multisig_escrow").EscrowId.generate(),
        amount=10**18,
        asset=evm.Erc20Asset(1, evm.TOKEN, "USDC", 6),
        deployment_salt=b"\x42" * 32,
    )
    evidence = SafeFundingEvidence(
        base.chain.safe.address,
        1,
        NativeAsset(1),
        b"\x22" * 32,
        10**18,
        1,
        10,
    )
    context = evm.context(evm.ManualClock())
    assert EvmAdapter().verify_funding(native, evidence, context)
    with pytest.raises(FundingError):
        EvmAdapter().verify_funding(erc, evidence, context)


def test_evm_fee_policy_is_zero() -> None:
    item = replace(evm.terms(), fee_policy=FeePolicy(1, 2))
    with pytest.raises(TermsError):
        EvmAdapter().validate_terms(item)


def test_extra_bitcoin_utxo_is_rejected() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    extra = BtcReleaseParams(
        (
            utxo,
            __import__("multisig_escrow.bitcoin", fromlist=["BtcUtxo"]).BtcUtxo(
                b"\x77" * 32, 1, 500_000, target.script_pubkey, 1, 10
            ),
        ),
        1500,
    )
    with pytest.raises(FundingError):
        escrow.propose_release(SignerId("buyer"), extra)


def test_approval_payload_failure_is_atomic_and_repairable() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    proposal = escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    first = btc.sign(proposal.plan.psbt_base64, wallet.roots[0])
    second = btc.sign(proposal.plan.psbt_base64, wallet.roots[1])

    class FailSecond:
        def __init__(self, inner):
            self.inner = inner
            self.calls = 0

        def load(self, escrow_id):
            return self.inner.load(escrow_id)

        def save(self, record, revision):
            self.inner.save(record, revision)

        def save_payload(self, escrow_id, signature_hash, payload):
            self.calls += 1
            if self.calls == 2:
                raise RuntimeError("disk full")
            self.inner.save_payload(escrow_id, signature_hash, payload)

    escrow._store = FailSecond(store)
    escrow.approve(PsbtApproval(first))
    with pytest.raises(RuntimeError):
        escrow.approve(PsbtApproval(second))
    persisted = store.load(escrow.terms.escrow_id)
    assert len(persisted.approvals) == 1
    assert persisted.status is Status.RELEASE_PENDING

    loaded = BitcoinEscrow.load(escrow.terms.escrow_id, store=store, clock=clock)
    loaded.approve(PsbtApproval(second))
    assert len(loaded.finalize().raw_tx or b"") > 0


def test_record_json_round_trip_bitcoin_and_evm() -> None:
    clock, wallet, escrow, store, target, utxo, proposal, final = btc.released()
    escrow.mark_broadcast(BroadcastEvidence(final.txid, final.payload_hash, final.raw_tx))
    clock.advance(hours=1)
    escrow.confirm(final.txid, 1)
    text = escrow.record.to_json()
    loaded = EscrowRecord.from_json(text, BitcoinAdapter())
    assert loaded == escrow.record
    assert loaded.broadcast is not None
    assert loaded.broadcast.raw_tx == final.raw_tx

    clock2, ev, store2, proposal2 = evm.ready()
    final2 = ev.finalize()
    ev.mark_broadcast(
        BroadcastEvidence(
            b"\x33" * 32,
            final2.payload_hash,
            safe_execution_log=EXECUTION_SUCCESS_TOPIC + final2.payload_hash + b"\x00" * 32,
        )
    )
    clock2.advance(hours=1)
    ev.confirm(b"\x33" * 32, 1)
    loaded2 = EscrowRecord.from_json(ev.record.to_json(), EvmAdapter())
    assert loaded2 == ev.record


def test_record_json_rejects_tamper_and_unknown_fields() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    data = json.loads(escrow.record.to_json())
    data["terms_hash"] = "00" * 32
    with pytest.raises(ValidationError):
        EscrowRecord.from_json(json.dumps(data), BitcoinAdapter())
    data = json.loads(escrow.record.to_json())
    data["schema_version"] = SCHEMA_VERSION + 1
    with pytest.raises(ValidationError):
        EscrowRecord.from_json(json.dumps(data), BitcoinAdapter())
    data = json.loads(escrow.record.to_json())
    data["unknown"] = True
    with pytest.raises(ValidationError):
        EscrowRecord.from_json(json.dumps(data), BitcoinAdapter())


def test_release_origin_expired_is_rejected() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    proposal = replace(escrow.record.proposal, origin_status=Status.EXPIRED)
    record = replace(escrow.record, proposal=proposal)
    with pytest.raises(StateError):
        check(record)
    with pytest.raises(StateError):
        MemoryStore().save(record, 0)
    with pytest.raises((StateError, ValidationError)):
        EscrowRecord.from_json(record.to_json(), BitcoinAdapter())


def test_proposer_must_be_in_policy_and_dispute_needs_arbiter() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded(
        release_policy=QuorumPolicy(2, (SignerId("seller"), SignerId("arbiter")))
    )
    from multisig_escrow import StateError

    with pytest.raises(StateError):
        escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    with pytest.raises(PolicyError):
        DisputePolicy(True, False, ())


def test_evm_raw_transaction_and_log_rules() -> None:
    clock, ev, store, proposal = evm.ready()
    final = ev.finalize()
    wrapper = _wrapper(ev.record.proposal)
    log = EXECUTION_SUCCESS_TOPIC + final.payload_hash + b"\x00" * 32
    with pytest.raises(VerificationError):
        EvmAdapter().verify_broadcast(
            wrapper,
            BroadcastEvidence(
                b"\x33" * 32, final.payload_hash, raw_tx=b"junk", safe_execution_log=log
            ),
            ev.terms,
        )
    assert EvmAdapter().verify_broadcast(
        wrapper,
        BroadcastEvidence(
            b"\x33" * 32, final.payload_hash, raw_tx=final.calldata, safe_execution_log=log
        ),
        ev.terms,
    )
    with pytest.raises(VerificationError):
        EvmAdapter().verify_broadcast(
            wrapper,
            BroadcastEvidence(
                b"\x33" * 32, final.payload_hash, safe_execution_log=final.payload_hash
            ),
            ev.terms,
        )


def test_evm_policy_context_and_safe_builders() -> None:
    clock, ev, store, proposal = evm.ready()
    final = ev.finalize()
    plan = proposal.plan.chain_payload
    owners = ev.terms.chain.safe.owners
    result = verify_safe_transfer(
        plan,
        final.calldata,
        final.calldata and (),
        required_owners=frozenset(owners),
        approver_threshold=3,
    )
    assert result.policy_quorum is False
    safe = ev.terms.chain.safe
    native = safe.build_native_transfer(owners[0], 1, 1)
    assert native.signing_hash
    erc = safe.build_erc20_transfer(evm.TOKEN, owners[0], 1, 1)
    assert erc.signing_hash
    approvals = tuple(
        SafeApproval(key.sign_msg_hash(plan.signing_hash).to_bytes()) for key in evm.KEYS[:2]
    )
    assert plan.execution_calldata(approvals)
    assert plan.outer_transaction(approvals).data


def test_error_context_and_public_protocols() -> None:
    from multisig_escrow.fsm import apply
    from tests import fsm_fakes

    assert ChainReader
    row = fsm_fakes.funded()
    with pytest.raises(Exception) as caught:
        apply(row, Cancel(SignerId("buyer")), fsm_fakes.at(2))
    assert caught.value.context["state"] == "funded"
    assert caught.value.context["event"] == "Cancel"
    from multisig_escrow.bitcoin import BtcSigner as Signer
    from tests.btc_signer import make_wallet

    wallet = make_wallet()
    key = Signer.from_xpub(
        wallet.policy.signers[0].xpub,
        wallet.policy.signers[0].fingerprint,
        wallet.policy.signers[0].origin_path,
        wallet.policy.signers[0].derive_path,
        wallet.policy.signers[0].network,
        SignerId("buyer"),
    )
    assert key.public_key() == wallet.policy.signers[0].public_key()


def test_evm_finalize_policy_context() -> None:
    ids = (SignerId("buyer"), SignerId("seller"), SignerId("arbiter"))
    clock, escrow, store = evm.create()
    terms = replace(
        escrow.terms,
        release_policy=QuorumPolicy(3, ids),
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
    with pytest.raises(SignatureError):
        EvmAdapter().finalize(
            _wrapper(escrow.record.proposal),
            tokens,
            payloads,
            escrow.terms,
        )


def test_confirm_block_height_is_monotonic() -> None:
    from multisig_escrow import StateError

    clock, wallet, escrow, store, target, utxo, proposal, final = btc.released()
    clock.advance(hours=1)
    escrow.mark_broadcast(BroadcastEvidence(final.txid, final.payload_hash, final.raw_tx))
    with pytest.raises(StateError):
        escrow.confirm(final.txid, 1, block_height=0)
    assert escrow.status is Status.RELEASE_BROADCAST


def test_psbt_signer_ids_and_warnings() -> None:
    clock, wallet, escrow, store, target, utxo = btc.funded()
    proposal = escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    result = verify_psbt(_btc_signed(proposal, wallet).to_base64(), proposal.plan.chain_payload)
    assert result.signer_ids
    assert result.errors == ()


def test_erc20_summary_warns() -> None:
    clock, ev, store = evm.create(asset=evm.Erc20Asset(1, evm.TOKEN, "USDC", 6))
    ev.fund(
        SafeFundingEvidence(
            ev.terms.chain.safe.address,
            1,
            ev.terms.asset,
            b"\x22" * 32,
            ev.terms.amount,
            1,
            10,
        ),
        evm.context(clock),
    )
    clock.advance(hours=1)
    proposal = ev.propose_release(SignerId("buyer"), EvmReleaseParams(7))
    assert "token" in proposal.summary().warnings


def test_wrong_evm_asset_funding_is_rejected() -> None:
    clock, ev, store = evm.create(asset=evm.Erc20Asset(1, evm.TOKEN, "USDC", 6))
    evidence = SafeFundingEvidence(
        ev.terms.chain.safe.address,
        1,
        NativeAsset(1),
        b"\x22" * 32,
        ev.terms.amount,
        1,
        10,
    )
    with pytest.raises(FundingError):
        ev.fund(evidence, evm.context(clock))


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


def test_evm_legacy_raw_transaction_binding() -> None:
    clock, ev, store, proposal = evm.ready()
    final = ev.finalize()
    wrapper = _wrapper(ev.record.proposal)
    safe = ev.terms.chain.safe.address.to_bytes()
    raw = _rlp(
        [
            0,
            1,
            21_000,
            safe,
            0,
            final.calldata,
            27,
            1,
            1,
        ]
    )
    from eth_utils.crypto import keccak

    assert EvmAdapter().verify_broadcast(
        wrapper,
        BroadcastEvidence(
            keccak(raw),
            final.payload_hash,
            raw_tx=raw,
            safe_execution_log=EXECUTION_SUCCESS_TOPIC + final.payload_hash + b"\x00" * 32,
        ),
        ev.terms,
    )
    with pytest.raises(VerificationError):
        EvmAdapter().verify_broadcast(
            wrapper,
            BroadcastEvidence(
                b"\x33" * 32,
                final.payload_hash,
                raw_tx=_rlp([0, 1, 21_000, b"\x00" * 20, 0, final.calldata, 27, 1, 1]),
                safe_execution_log=EXECUTION_SUCCESS_TOPIC + final.payload_hash + b"\x00" * 32,
            ),
            ev.terms,
        )
