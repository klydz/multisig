from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from multisig_escrow.core import ChainTip, EscrowId, EvidenceContext, SignerId
from multisig_escrow.core.errors import (
    DependencyError,
    FreshnessError,
    SettlementError,
    StateError,
    ValidationError,
    VerificationError,
)
from multisig_escrow.monero import (
    MoneroAdapter,
    MoneroApproval,
    MoneroApprovalKey,
    MoneroCryptoEvidence,
    MoneroEscrow,
    MoneroFeePolicy,
    MoneroKeyImage,
    MoneroMultisigDescriptor,
    MoneroOutputBinding,
    MoneroOxideVerifier,
    MoneroPayout,
    MoneroRefundAcknowledgement,
    MoneroRefundParams,
    MoneroReleaseParams,
    MoneroRingContext,
    MoneroSignedOutput,
    MoneroSignedTxSet,
)
from multisig_escrow.monero.crypto import crypto_evidence_hash
from multisig_escrow.store import MemoryStore
from tests import test_facade_bitcoin as btc
from tests.test_monero_foundation import (
    _descriptor,
    _evidence,
    _funding_context,
    _FundingVerifier,
    _pre_signed_setup,
    _signed_setup,
    _terms,
)

_ROOT = Path(__file__).resolve().parents[1]
_FIXTURES = _ROOT / "tests" / "fixtures" / "monero_oxide"
_NOW = datetime(2026, 1, 1, tzinfo=UTC)
_TXID = bytes.fromhex("efd109f6cec3530a98c5d87d5058ed87fd616d8afdcf6655a11ac8a6b56ab27e")


def _vector() -> tuple[MoneroSignedTxSet, MoneroRingContext]:
    tx = json.loads((_FIXTURES / "clsag_tx.json").read_text())
    rings = json.loads((_FIXTURES / "ring_data.json").read_text())
    members = tuple(tuple(bytes.fromhex(item["key"]) for item in ring) for ring in rings)
    commitments = tuple(tuple(bytes.fromhex(item["mask"]) for item in ring) for ring in rings)
    images = tuple(
        MoneroKeyImage(
            bytes.fromhex(item["key_image"]),
            b"\x01" * 32,
            0,
            16,
            b"\x02" * 32,
        )
        for item in (
            {"key_image": "d8c6f077bb201ffdc16407df206cb5962ec635a4a4c9cd7551b88698d1bef497"},
            {"key_image": "8267c18a435f4a5dea50ad0f10755a4fd7783340beb3a3903a67fa14938edf42"},
        )
    )
    signed = MoneroSignedTxSet(
        bytes.fromhex(tx["hex"]),
        _TXID,
        images,
        0,
        2_605_200_000,
    )
    ring = MoneroRingContext(
        ChainTip(1, b"\x03" * 32, _NOW),
        members,
        (),
        None,
        commitments,
    )
    return signed, ring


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


def test_monero_oxide_known_vector(oxide_binary: str) -> None:
    signed, ring = _vector()
    evidence = MoneroOxideVerifier(oxide_binary).verify(signed, ring)
    assert evidence.backend_id == "monero-oxide"
    assert evidence.backend_version == "0.1.0"
    assert evidence.clsag_verified is True
    assert evidence.range_proof_verified is True
    assert evidence.balance_verified is True
    assert evidence.txid == _TXID
    assert evidence.fee == 2_605_200_000


def test_monero_oxide_rejects_missing_binary(tmp_path: Path) -> None:
    with pytest.raises(DependencyError):
        MoneroOxideVerifier(tmp_path / "missing").verify(*_vector())


def test_monero_oxide_rejects_missing_commitments() -> None:
    signed, ring = _vector()
    broken = MoneroRingContext(
        ring.tip,
        ring.ring_members,
        (),
        None,
    )
    with pytest.raises(VerificationError):
        MoneroOxideVerifier("/missing").verify(signed, broken)


class _SettlementVerifier:
    def verify(self, terms, plan, signed, ring) -> None:
        return None


class _FakeVerifier:
    backend_id = "monero-oxide"
    backend_version = "0.1.0"

    def __init__(self, *, fee: int | None = None) -> None:
        self.fee = fee

    def verify(self, signed: MoneroSignedTxSet, ring: MoneroRingContext) -> MoneroCryptoEvidence:
        fee = signed.fee if self.fee is None else self.fee
        images = tuple(item.key_image for item in signed.key_images)
        outputs = tuple(
            MoneroOutputBinding(item.output_key, item.commitment)
            for item in signed.outputs
        )
        return MoneroCryptoEvidence(
            self.backend_id,
            self.backend_version,
            signed.txid,
            fee,
            signed.unlock_time,
            images,
            outputs,
            True,
            True,
            True,
            crypto_evidence_hash(
                self.backend_id,
                self.backend_version,
                signed.txid,
                fee,
                signed.unlock_time,
                images,
                outputs,
            ),
        )


def _fake_ring() -> MoneroRingContext:
    members = (tuple(bytes([index + 1]) * 32 for index in range(16)),)
    commitments = (tuple(bytes([index + 17]) * 32 for index in range(16)),)
    return MoneroRingContext(ChainTip(1, b"\x09" * 32, _NOW), members, (), None, commitments)


def test_monero_crypto_adapter_binding() -> None:
    terms, plan, signed, output = _signed_setup()
    ring = _fake_ring()
    plan = replace(plan, ring_context_hash=ring.context_hash)
    adapter = MoneroAdapter()
    evidence = adapter.verify_signed_tx_set_crypto(
        terms,
        plan,
        signed,
        ring,
        _FakeVerifier(),
    )
    assert evidence.fee == signed.fee
    with pytest.raises(VerificationError):
        adapter.verify_signed_tx_set_crypto(
            terms,
            plan,
            signed,
            ring,
            _FakeVerifier(fee=signed.fee + 1),
        )


def test_monero_crypto_requires_configured_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MONERO_OXIDE_VERIFY_BIN", raising=False)
    with pytest.raises(DependencyError):
        MoneroOxideVerifier.from_env()


def test_monero_crypto_evidence_validation() -> None:
    signed, ring = _vector()
    with pytest.raises(VerificationError):
        MoneroCryptoEvidence(
            "monero-oxide",
            "0.1.0",
            signed.txid,
            signed.fee,
            signed.unlock_time,
            (),
            (MoneroOutputBinding(b"\x01" * 32, b"\x02" * 32),),
            True,
            True,
            True,
            b"\x01" * 32,
        )
    with pytest.raises(VerificationError):
        MoneroCryptoEvidence(
            "monero-oxide",
            "0.1.0",
            signed.txid,
            signed.fee,
            signed.unlock_time,
            (signed.key_images[0].key_image,),
            (MoneroOutputBinding(b"\x01" * 32, b"\x02" * 32),),
            False,
            True,
            True,
            b"\x01" * 32,
        )


class _BadEvidenceVerifier:
    backend_id = "monero-oxide"
    backend_version = "0.1.0"

    def __init__(self, field: str, value: object) -> None:
        self.field = field
        self.value = value

    def verify(self, signed: MoneroSignedTxSet, ring: MoneroRingContext) -> MoneroCryptoEvidence:
        values = {
            "backend_id": "monero-oxide",
            "backend_version": "0.1.0",
            "txid": signed.txid,
            "fee": signed.fee,
            "unlock_time": signed.unlock_time,
            "key_images": tuple(item.key_image for item in signed.key_images),
            "outputs": tuple(
                MoneroOutputBinding(item.output_key, item.commitment)
                for item in signed.outputs
            ),
            "clsag_verified": True,
            "range_proof_verified": True,
            "balance_verified": True,
            "evidence_hash": b"\x01" * 32,
        }
        values[self.field] = self.value
        values["evidence_hash"] = crypto_evidence_hash(
            values["backend_id"],  # type: ignore[arg-type]
            values["backend_version"],  # type: ignore[arg-type]
            values["txid"],  # type: ignore[arg-type]
            values["fee"],  # type: ignore[arg-type]
            values["unlock_time"],  # type: ignore[arg-type]
            values["key_images"],  # type: ignore[arg-type]
            values["outputs"],  # type: ignore[arg-type]
        )
        return MoneroCryptoEvidence(**values)  # type: ignore[arg-type]


def test_monero_crypto_adapter_rejects_bad_evidence() -> None:
    terms, plan, signed, output = _signed_setup()
    ring = _fake_ring()
    plan = replace(plan, ring_context_hash=ring.context_hash)
    adapter = MoneroAdapter()
    for verifier in (
        _BadEvidenceVerifier("txid", b"\x02" * 32),
        _BadEvidenceVerifier("fee", signed.fee + 1),
        _BadEvidenceVerifier("unlock_time", signed.unlock_time + 1),
        _BadEvidenceVerifier("key_images", (b"\x03" * 32,)),
        _BadEvidenceVerifier("backend_id", "other"),
    ):
        with pytest.raises(VerificationError):
            adapter.verify_signed_tx_set_crypto(
                terms,
                plan,
                signed,
                ring,
                verifier,
            )
    bad_backend = _FakeVerifier()
    bad_backend.backend_id = 1  # type: ignore[assignment]
    with pytest.raises(ValidationError):
        adapter.verify_signed_tx_set_crypto(
            terms,
            plan,
            signed,
            ring,
            bad_backend,
        )


def test_monero_crypto_verifier_process_faults(tmp_path: Path) -> None:
    terms, plan, signed, output = _signed_setup()
    ring = _fake_ring()
    script = tmp_path / "verify.py"
    script.write_text(
        f"#!{__import__('sys').executable}\n"
        "import sys\n"
        "print('{\"ok\": false}')\n"
    )
    script.chmod(0o700)
    with pytest.raises(VerificationError):
        MoneroOxideVerifier(script).verify(signed, ring)
    script.write_text(f"#!{__import__('sys').executable}\nraise SystemExit(2)\n")
    script.chmod(0o700)
    with pytest.raises(VerificationError):
        MoneroOxideVerifier(script).verify(signed, ring)
    script.write_text(f"#!{__import__('sys').executable}\nprint('not json')\n")
    script.chmod(0o700)
    with pytest.raises(VerificationError):
        MoneroOxideVerifier(script).verify(signed, ring)


def _script(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "verify.py"
    path.write_text(f"#!{__import__('sys').executable}\n{body}\n")
    path.chmod(0o700)
    return path


def test_monero_crypto_verifier_json_faults(tmp_path: Path) -> None:
    signed, ring = _vector()
    zero = "00" * 32
    outputs = (
        '{"ok":false}',
        '{"ok":true,"txid":"00"*32,"fee":0,"unlock_time":0,"key_images":[],"clsag":true,"range":true,"balance":true}',
        '{"ok":true,"txid":"00"*32,"fee":"bad","unlock_time":0,"key_images":["00"*32],"clsag":true,"range":true,"balance":true}',
        f'{{"ok":true,"txid":"{zero}","fee":0,"unlock_time":0,"key_images":["{zero}"],"outputs":[],"clsag":true,"range":true,"balance":true}}',
        f'{{"ok":true,"txid":"{zero}","fee":0,"unlock_time":0,"key_images":["{zero}"],"outputs":[{{}}],"clsag":true,"range":true,"balance":true}}',
        '{"ok":true,"txid":"00"*32,"fee":0,"unlock_time":0,"key_images":["00"*32],"clsag":false,"range":true,"balance":true}',
        '{"ok":true,"txid":"00"*32,"fee":0,"unlock_time":0,"key_images":["00"*32],"clsag":true,"range":false,"balance":true}',
        '{"ok":true,"txid":"00"*32,"fee":0,"unlock_time":0,"key_images":["00"*32],"clsag":true,"range":true,"balance":false}',
        '{"ok":true,"txid":"00"*32,"fee":0,"unlock_time":0,"key_images":["00"*32],"clsag":true,"range":true,"balance":true}',
    )
    for payload in outputs:
        script = _script(tmp_path, f"print({payload!r})")
        with pytest.raises(VerificationError):
            MoneroOxideVerifier(script).verify(signed, ring)


def test_monero_crypto_adapter_extra_faults() -> None:
    terms, plan, signed, output = _signed_setup()
    ring = _fake_ring()
    plan = replace(plan, ring_context_hash=ring.context_hash)
    adapter = MoneroAdapter()
    with pytest.raises(ValidationError):
        adapter.verify_signed_tx_set_crypto(terms, plan, signed, object(), _FakeVerifier())  # type: ignore[arg-type]
    class Bad:
        backend_id = "monero-oxide"
        backend_version = "0.1.0"
        def verify(self, signed: MoneroSignedTxSet, ring: MoneroRingContext):
            return object()
    with pytest.raises(VerificationError):
        adapter.verify_signed_tx_set_crypto(terms, plan, signed, ring, Bad())
    with pytest.raises(VerificationError):
        adapter.verify_signed_tx_set_crypto(
            terms,
            plan,
            signed,
            _fake_ring(),
            _BadEvidenceVerifier("backend_version", "0.2.0"),
        )


def test_monero_crypto_ring_shape_errors() -> None:
    members = tuple(tuple(bytes([index + 1]) * 32 for index in range(16)) for _ in range(2))
    commitments = (tuple(bytes([index + 17]) * 32 for index in range(16)),)
    with pytest.raises(ValidationError):
        MoneroRingContext(ChainTip(1, b"\x09" * 32, _NOW), members, (), None, commitments)


def test_monero_built_plan_crypto_known_vector(oxide_binary: str) -> None:
    signed, ring = _vector()
    terms = _terms(
        amount=3_000_000_000,
        fee_policy=MoneroFeePolicy(0, 3_000_000_000),
    )
    verifier = MoneroOxideVerifier(oxide_binary)
    raw_evidence = verifier.verify(signed, ring)
    images = tuple(
        replace(item, unsigned_tx_hash=b"\x40" * 32) for item in signed.key_images
    )
    params = MoneroReleaseParams(
        images,
        signed.fee,
        ring.context_hash,
        b"\x40" * 32,
        change=1,
        output_bindings=raw_evidence.outputs,
    )
    adapter = MoneroAdapter()
    plan = adapter.build_release(terms, params)
    signed = replace(
        signed,
        key_images=images,
        outputs=(
            MoneroSignedOutput(
                terms.seller_payout,
                terms.amount - signed.fee - 1,
                raw_evidence.outputs[0].output_key,
                raw_evidence.outputs[0].commitment,
            ),
            MoneroSignedOutput(
                MoneroPayout(terms.multisig.address, 0, 0),
                1,
                raw_evidence.outputs[1].output_key,
                raw_evidence.outputs[1].commitment,
            ),
        ),
    )
    adapter.verify_signed_tx_set(terms, plan, signed)
    evidence = adapter.verify_signed_tx_set_crypto(
        terms,
        plan,
        signed,
        ring,
        verifier,
    )
    assert evidence.clsag_verified is True
    assert evidence.range_proof_verified is True
    assert evidence.balance_verified is True
    assert evidence.txid == signed.txid


def test_monero_escrow_happy_path(oxide_binary: str) -> None:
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
    verifier = MoneroOxideVerifier(oxide_binary)
    raw_evidence = verifier.verify(signed, ring)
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
                raw_evidence.outputs[0].output_key,
                raw_evidence.outputs[0].commitment,
            ),
            MoneroSignedOutput(
                MoneroPayout(terms.multisig.address, 0, 0),
                1,
                raw_evidence.outputs[1].output_key,
                raw_evidence.outputs[1].commitment,
            ),
        ),
    )
    store = MemoryStore()
    escrow = MoneroEscrow.create(terms, store=store, clock=btc.ManualClock())
    escrow.fund(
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
        output_bindings=raw_evidence.outputs,
    )
    plan = escrow.propose_release(terms.multisig.signers[0].signer_id, params)
    context = escrow.approval_context(images[0].key_image)
    for private in (buyer_private, seller_private):
        approval = MoneroApproval(
            SignerId(
                "buyer" if private is buyer_private else "seller"
            ),
            private.sign(context.digest()),
            images[0].key_image,
        )
        escrow.approve(approval)
    assert escrow.status.value == "release_ready"
    with pytest.raises(VerificationError):
        escrow.finalize(signed, ring, verifier)
    stale_ring = replace(
        ring,
        tip=ChainTip(1, b"\x03" * 32, _NOW - timedelta(hours=2)),
    )
    with pytest.raises(FreshnessError):
        escrow.finalize(
            signed,
            stale_ring,
            verifier,
            settlement_verifier=_SettlementVerifier(),
        )
    with pytest.raises(SettlementError):
        escrow.mark_broadcast(object(), signed, ring, verifier)  # type: ignore[arg-type]
    settlement = escrow.verify_settlement(
        signed,
        ring,
        verifier,
        settlement_verifier=_SettlementVerifier(),
    )
    settlement.assert_valid()
    final = escrow.finalize(
        signed,
        ring,
        verifier,
        settlement_verifier=_SettlementVerifier(),
    )
    assert final.txid == signed.txid
    with pytest.raises((SettlementError, VerificationError)):
        escrow.mark_broadcast(settlement, signed, ring, verifier)
    escrow.mark_broadcast(
        settlement,
        signed,
        ring,
        verifier,
        settlement_verifier=_SettlementVerifier(),
    )
    escrow.confirm(signed.txid, 1)
    assert escrow.status.value == "released"
    assert plan.unsigned_tx_set_hash == b"\x40" * 32


def test_monero_escrow_adversarial_funding_and_approval(oxide_binary: str) -> None:
    terms, private, key, image, plan = _pre_signed_setup()
    image = replace(
        image,
        txid=b"\x02" * 32,
        output_index=0,
        unsigned_tx_hash=plan.unsigned_tx_set_hash,
    )
    store = MemoryStore()
    escrow = MoneroEscrow.create(terms, store=store, clock=btc.ManualClock())
    with pytest.raises(FreshnessError):
        escrow.fund(
            _evidence(),
            EvidenceContext(
                _NOW,
                ChainTip(10, b"\x01" * 32, _NOW - timedelta(hours=2)),
            ),
        )
    escrow.fund(
        _evidence(amount=terms.amount),
        _funding_context(),
        verifier=_FundingVerifier(),
    )
    escrow.propose_release(
        SignerId("buyer"),
        MoneroReleaseParams(
            (image,),
            10,
            b"\x01" * 32,
            plan.unsigned_tx_set_hash,
            output_bindings=(
                MoneroOutputBinding(b"\x20" * 32, b"\x21" * 32),
            ),
        ),
    )
    with pytest.raises(ValidationError):
        escrow.approve(
            MoneroApproval(
                SignerId("buyer"),
                b"\x01" * 64,
                b"\x09" * 32,
            )
        )
    second = MoneroEscrow.create(terms, store=MemoryStore(), clock=btc.ManualClock())
    second.fund(_evidence(), _funding_context(), verifier=_FundingVerifier())
    with pytest.raises(SettlementError):
        second.propose_refund(
            SignerId("buyer"),
            MoneroRefundParams(
                (image,),
                10,
                b"\x01" * 32,
                plan.unsigned_tx_set_hash,
            ),
        )


def test_monero_facade_lifecycle_and_errors(oxide_binary: str) -> None:
    from multisig_escrow.monero.facade import _signer

    terms, private, key, image, plan = _pre_signed_setup()
    image = replace(
        image,
        txid=b"\x02" * 32,
        output_index=0,
        unsigned_tx_hash=plan.unsigned_tx_set_hash,
    )
    store = MemoryStore()
    escrow = MoneroEscrow.create(terms, store=store, clock=btc.ManualClock())
    assert escrow.record.terms.escrow_id == escrow.terms.escrow_id
    assert escrow.status.value == "draft"
    assert escrow.monero_terms == terms
    assert escrow.terms_hash == escrow.record.terms_hash
    assert escrow.adapter.manifest.adapter_id == "monero"
    assert escrow.funding_target().amount == terms.amount
    with pytest.raises(StateError):
        escrow.approval_context(image.key_image)
    with pytest.raises(StateError):
        escrow.finalize(*_vector())
    with pytest.raises(SettlementError):
        escrow.mark_broadcast(object(), *_vector())  # type: ignore[arg-type]
    with pytest.raises(StateError):
        escrow.approve(
            MoneroApproval(
                SignerId("buyer"),
                b"\x01" * 64,
                image.key_image,
            )
        )
    with pytest.raises(StateError):
        _signer(terms, SignerId("ghost"))
    with pytest.raises(ValidationError):
        MoneroEscrow.create(object(), MemoryStore())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroEscrow(object(), terms, MemoryStore(), btc.ManualClock())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroEscrow(escrow.record, object(), MemoryStore(), btc.ManualClock())  # type: ignore[arg-type]
    loaded = MoneroEscrow.load(
        escrow.record.terms.escrow_id,
        terms,
        store,
        btc.ManualClock(),
    )
    assert loaded.status.value == "draft"


def test_monero_asset_and_params_errors() -> None:
    from multisig_escrow.monero import MoneroAsset, MoneroKeyImage
    from multisig_escrow.monero.params import MoneroReleaseParams

    with pytest.raises(ValidationError):
        MoneroAsset("BTC")
    with pytest.raises(ValidationError):
        MoneroAsset(decimals=8)
    with pytest.raises(ValidationError):
        MoneroReleaseParams(
            (object(),),  # type: ignore[arg-type]
            1,
            b"\x01" * 32,
            b"\x02" * 32,
        )
    with pytest.raises(ValidationError):
        MoneroReleaseParams(
            (MoneroKeyImage(b"\x01" * 32, b"\x02" * 32, 0, 16, b"\x03" * 32),
             MoneroKeyImage(b"\x01" * 32, b"\x02" * 32, 0, 16, b"\x03" * 32)),
            1,
            b"\x01" * 32,
            b"\x02" * 32,
        )


def test_monero_refund_module_type_errors() -> None:
    from multisig_escrow.monero import (
        MoneroRefundAcknowledgementContext,
        MoneroRefundMode,
        verify_refund_acknowledgement,
    )

    terms = _terms(refund_mode=MoneroRefundMode.PRE_SIGNED_UNLOCK, unlock_time=100)
    image = MoneroKeyImage(b"\x01" * 32, b"\x02" * 32, 0, 16, b"\x03" * 32)
    context = MoneroRefundAcknowledgementContext(
        terms.chain,
        EscrowId(b"\x01" * 32),
        terms.terms_hash,
        b"\x04" * 32,
        image.key_image,
        1,
        100,
        SignerId("seller"),
    )
    ack = MoneroRefundAcknowledgement(
        SignerId("seller"),
        b"\x04" * 32,
        image.key_image,
        1,
        100,
        b"\x05" * 64,
    )
    with pytest.raises(ValidationError):
        verify_refund_acknowledgement(object(), object(), context)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        verify_refund_acknowledgement(ack, object(), context)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        verify_refund_acknowledgement(ack, MoneroApprovalKey(b"\x06" * 32), object())  # type: ignore[arg-type]


def test_monero_verifier_binary_hash(tmp_path: Path) -> None:
    import hashlib

    binary = tmp_path / "verifier"
    binary.write_bytes(b"verifier")
    wrong = MoneroOxideVerifier(binary, expected_sha256="00" * 32)
    with pytest.raises(DependencyError):
        wrong._check_binary()
    right = MoneroOxideVerifier(
        binary,
        expected_sha256=hashlib.sha256(b"verifier").hexdigest(),
    )
    right._check_binary()
    with pytest.raises(DependencyError):
        MoneroOxideVerifier(binary, expected_sha256=b"short")
