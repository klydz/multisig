from __future__ import annotations

import shutil
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from examples.escrow_service import EscrowService
from multisig_escrow import BroadcastEvidence, SignerId, StateError
from multisig_escrow.core.errors import VerificationError
from multisig_escrow.evm.verify import EXECUTION_SUCCESS_TOPIC
from multisig_escrow.monero import (
    MoneroApproval,
    MoneroApprovalKey,
    MoneroFeePolicy,
    MoneroMultisigDescriptor,
    MoneroOxideVerifier,
    MoneroPayout,
    MoneroReleaseParams,
    MoneroSignedOutput,
)
from multisig_escrow.store import MemoryStore
from tests import test_facade_bitcoin as btc
from tests import test_facade_evm as evm
from tests.test_monero_crypto import (
    _SettlementVerifier,
    _vector,
)
from tests.test_monero_foundation import (
    _descriptor,
    _evidence,
    _funding_context,
    _FundingVerifier,
    _terms,
)

_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def oxide_binary() -> str:
    cargo_bin = shutil.which("cargo")
    if cargo_bin is None:
        pytest.skip("cargo unavailable")
    manifest = _ROOT / "tools" / "monero_oxide_verify" / "Cargo.toml"
    result = subprocess.run(
        [cargo_bin, "build", "--release", "--manifest-path", str(manifest)],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if result.returncode != 0:
        pytest.skip("monero-oxide verifier unavailable")
    return str(manifest.parent / "target" / "release" / "monero_oxide_verify")


def test_service_bitcoin_round_trip_and_reload() -> None:
    clock, wallet, source, _store, _target, evidence, utxo = btc.setup()
    service = EscrowService(clock=clock)
    escrow_id = service.create_bitcoin(source.terms)
    assert service.status(escrow_id) == "draft"
    assert service.load_bitcoin(escrow_id).terms == source.terms

    service.fund_bitcoin(escrow_id, evidence)
    assert service.status(escrow_id) == "funded"
    assert service.record(escrow_id).funding is not None

    proposal = service.propose_release_bitcoin(
        escrow_id,
        SignerId("buyer"),
        btc.BtcReleaseParams((utxo,), 1500),
    )
    first = btc.sign(proposal.plan.psbt_base64, wallet.roots[0])
    second = btc.sign(proposal.plan.psbt_base64, wallet.roots[1])
    service.approve_bitcoin(escrow_id, btc.PsbtApproval(first))
    assert service.status(escrow_id) == "release_pending"
    service.approve_bitcoin(escrow_id, btc.PsbtApproval(second))
    assert service.status(escrow_id) == "release_ready"

    final = service.finalize_bitcoin(escrow_id)
    assert final.raw_tx is not None
    service.mark_broadcast_bitcoin(
        escrow_id,
        BroadcastEvidence(final.txid, final.payload_hash, final.raw_tx),
    )
    assert service.status(escrow_id) == "release_broadcast"
    service.confirm_bitcoin(escrow_id, final.txid, 1)
    assert service.status(escrow_id) == "released"

    reloaded = EscrowService(store=service.store, clock=clock)
    assert reloaded.status(escrow_id) == "released"
    assert reloaded.record(escrow_id).settlement is not None


def test_service_evm_round_trip_and_reload() -> None:
    clock = evm.ManualClock()
    service = EscrowService(clock=clock)
    terms = evm.terms()
    escrow_id = service.create_evm(terms)
    evidence = evm.SafeFundingEvidence(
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
        evm.EvmReleaseParams(7),
    )
    digest = proposal.plan.signing_hash
    service.approve_evm(escrow_id, evm.SafeApproval(evm.KEYS[0].sign_msg_hash(digest).to_bytes()))
    service.approve_evm(escrow_id, evm.SafeApproval(evm.KEYS[1].sign_msg_hash(digest).to_bytes()))
    assert service.status(escrow_id) == "release_ready"
    final = service.finalize_evm(escrow_id)
    service.mark_broadcast_evm(
        escrow_id,
        BroadcastEvidence(
            b"\x33" * 32,
            final.payload_hash,
            safe_execution_log=EXECUTION_SUCCESS_TOPIC + final.payload_hash + b"\x00" * 32,
        ),
    )
    service.confirm_evm(escrow_id, b"\x33" * 32, 1)
    assert service.status(escrow_id) == "released"
    assert EscrowService(store=service.store, clock=clock).status(escrow_id) == "released"


def test_service_monero_round_trip_and_reload(oxide_binary: str) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    buyer_private = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
    seller_private = Ed25519PrivateKey.from_private_bytes(b"\x12" * 32)
    buyer = replace(
        _descriptor().signers[0],
        approval_key=MoneroApprovalKey(buyer_private.public_key().public_bytes_raw()),
    )
    seller = replace(
        _descriptor().signers[1],
        approval_key=MoneroApprovalKey(seller_private.public_key().public_bytes_raw()),
    )
    base = _descriptor()
    terms = _terms(
        multisig=MoneroMultisigDescriptor(
            base.address,
            (buyer, seller, base.signers[2]),
            2,
            16,
            b"\x33" * 32,
        ),
        amount=3_000_000_000,
        fee_policy=MoneroFeePolicy(0, 3_000_000_000),
    )
    signed, ring = _vector()
    native = MoneroOxideVerifier(oxide_binary)
    raw = native.verify(signed, ring)
    images = tuple(
        replace(
            item,
            txid=b"\x02" * 32,
            output_index=0,
            unsigned_tx_hash=b"\x40" * 32,
        )
        for item in signed.key_images
    )
    signed = replace(
        signed,
        key_images=images,
        outputs=(
            MoneroSignedOutput(
                terms.seller_payout,
                terms.amount - signed.fee - 1,
                raw.outputs[0].output_key,
                raw.outputs[0].commitment,
            ),
            MoneroSignedOutput(
                MoneroPayout(terms.multisig.address, 0, 0),
                1,
                raw.outputs[1].output_key,
                raw.outputs[1].commitment,
            ),
        ),
    )
    service = EscrowService(store=MemoryStore(), clock=btc.ManualClock())
    escrow_id = service.create_monero(terms)
    service.fund_monero(
        escrow_id,
        _evidence(amount=terms.amount),
        _funding_context(),
        verifier=_FundingVerifier(),
    )
    params = MoneroReleaseParams(
        images,
        signed.fee,
        ring.context_hash,
        b"\x40" * 32,
        change=1,
        output_bindings=raw.outputs,
    )
    service.propose_release_monero(escrow_id, SignerId("buyer"), params)
    context = service.load_monero(escrow_id).approval_context(images[0].key_image)
    for private in (buyer_private, seller_private):
        service.approve_monero(
            escrow_id,
            MoneroApproval(
                SignerId("buyer" if private is buyer_private else "seller"),
                private.sign(context.digest()),
                images[0].key_image,
            ),
        )
    assert service.status(escrow_id) == "release_ready"
    with pytest.raises(VerificationError):
        service.verify_settlement_monero(
            escrow_id,
            signed,
            ring,
            native,
            settlement_verifier=None,
        )
    class BrokenSettlement:
        def verify(self, terms: object, plan: object, signed: object, ring: object) -> None:
            raise RuntimeError("settlement verifier down")

    with pytest.raises(RuntimeError):
        service.verify_settlement_monero(
            escrow_id,
            signed,
            ring,
            native,
            settlement_verifier=BrokenSettlement(),
        )
    token = service.verify_settlement_monero(
        escrow_id,
        signed,
        ring,
        native,
        settlement_verifier=_SettlementVerifier(),
    )
    final = service.finalize_monero(
        escrow_id,
        signed,
        ring,
        native,
        settlement_verifier=_SettlementVerifier(),
    )
    service.mark_broadcast_monero(
        escrow_id,
        token,
        signed,
        ring,
        native,
        settlement_verifier=_SettlementVerifier(),
    )
    service.confirm_monero(escrow_id, final.txid, 1)
    assert service.status(escrow_id) == "released"
    assert EscrowService(store=service.store, clock=service.clock).status(escrow_id) == "released"
    with pytest.raises(StateError):
        service.finalize_monero(
            escrow_id,
            signed,
            ring,
            native,
            settlement_verifier=_SettlementVerifier(),
        )
    with pytest.raises(StateError):
        service.mark_broadcast_monero(
            escrow_id,
            token,
            signed,
            ring,
            native,
            settlement_verifier=_SettlementVerifier(),
        )
    with pytest.raises(StateError):
        service.confirm_monero(escrow_id, final.txid, 1)
