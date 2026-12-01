from __future__ import annotations

import hashlib
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from multisig_escrow.core import (
    ChainFamily,
    ChainTip,
    EvidenceContext,
    Severity,
    VerificationCapability,
)
from multisig_escrow.core.codec import canonical_json, strict_loads
from multisig_escrow.core.errors import (
    FreshnessError,
    SettlementError,
    SignatureError,
    TermsError,
    ValidationError,
    VerificationError,
)
from multisig_escrow.core.ids import EscrowId, ProposalId, SignerId
from multisig_escrow.core.roles import Role
from multisig_escrow.fsm import SettlementAction
from multisig_escrow.monero import (
    MONERO_MANIFEST,
    MoneroAdapter,
    MoneroAddress,
    MoneroApproval,
    MoneroApprovalContext,
    MoneroApprovalKey,
    MoneroChain,
    MoneroFeePolicy,
    MoneroFinalizedSettlement,
    MoneroFundingEvidence,
    MoneroFundingMode,
    MoneroFundingTarget,
    MoneroKeyImage,
    MoneroMultisigDescriptor,
    MoneroNetwork,
    MoneroOutput,
    MoneroOutputBinding,
    MoneroPayout,
    MoneroRefundAcknowledgement,
    MoneroRefundAcknowledgementContext,
    MoneroRefundMode,
    MoneroRefundParams,
    MoneroReleaseParams,
    MoneroRingContext,
    MoneroSettlementPlan,
    MoneroSignedOutput,
    MoneroSignedTxSet,
    MoneroSigner,
    MoneroTerms,
    MoneroUnlockUnit,
    MoneroViewKeyPolicy,
    verify_approval,
    verify_refund_acknowledgement,
)

_GENESIS = b"\xaa" * 32
_NOW = datetime(2026, 1, 1, tzinfo=UTC)


_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_PREFIX = {
    MoneroNetwork.MAINNET: 18,
    MoneroNetwork.TESTNET: 53,
    MoneroNetwork.STAGENET: 24,
}
_LAST_SIZE = {1: 2, 2: 3, 3: 5, 4: 6, 5: 7, 6: 9, 7: 10, 8: 11}


def _encode_block(value: int, size: int) -> str:
    chars: list[str] = []
    for _ in range(size):
        value, remainder = divmod(value, 58)
        chars.append(_ALPHABET[remainder])
    return "".join(reversed(chars))


def _encode_address(raw: bytes) -> str:
    out: list[str] = []
    for offset in range(0, len(raw), 8):
        block = raw[offset : offset + 8]
        out.append(_encode_block(int.from_bytes(block, "big"), _LAST_SIZE[len(block)]))
    return "".join(out)


def _address(value: str, network: MoneroNetwork = MoneroNetwork.MAINNET) -> MoneroAddress:
    from Crypto.Hash import keccak

    if len(value) != 95 or any(char not in _ALPHABET for char in value):
        raise ValidationError("monero address test input")

    spend = hashlib.sha256(f"spend:{value}".encode()).digest()
    view = hashlib.sha256(f"view:{value}".encode()).digest()
    payload = bytes([_PREFIX[network]]) + spend + view
    checksum = keccak.new(digest_bits=256, data=payload).digest()[:4]
    return MoneroAddress(network, spend, view, _encode_address(payload + checksum))


def _signer(marker: int, role: Role) -> MoneroSigner:
    return MoneroSigner(
        SignerId(role.value),
        role,
        bytes([marker]) * 32,
        MoneroApprovalKey(bytes([marker + 10]) * 32),
    )


def _descriptor(
    network: MoneroNetwork = MoneroNetwork.MAINNET,
) -> MoneroMultisigDescriptor:
    return MoneroMultisigDescriptor(
        _address("4" + "A" * 94, network),
        (
            _signer(1, Role.BUYER),
            _signer(2, Role.SELLER),
            _signer(3, Role.ARBITER),
        ),
        2,
        16,
        b"\x33" * 32,
    )


def _terms(**changes: object) -> MoneroTerms:
    values = {
        "chain": MoneroChain(MoneroNetwork.MAINNET, _GENESIS),
        "multisig": _descriptor(),
        "buyer_payout": MoneroPayout(_address("4" + "C" * 94), 0, 0),
        "seller_payout": MoneroPayout(_address("8" + "B" * 94), 0, 1),
        "amount": 1_000_000,
        "fee_policy": MoneroFeePolicy(1, 1_000),
        "view_key_policy": MoneroViewKeyPolicy(
            (SignerId("buyer"), SignerId("seller")),
        ),
        "refund_mode": MoneroRefundMode.QUORUM_ONLY,
        "unlock_time": None,
        "unlock_unit": None,
    }
    values.update(changes)
    if (
        values["refund_mode"] is MoneroRefundMode.PRE_SIGNED_UNLOCK
        and "unlock_unit" not in changes
    ):
        values["unlock_unit"] = MoneroUnlockUnit.BLOCK
    return MoneroTerms(**values)  # type: ignore[arg-type]


def _key_image(marker: int = 1) -> MoneroKeyImage:
    return MoneroKeyImage(
        bytes([marker]) * 32,
        b"\x44" * 32,
        0,
        16,
        b"\x55" * 32,
    )


def test_monero_terms_round_trip() -> None:
    terms = _terms()
    adapter = MoneroAdapter()
    assert terms.unlock_time is None
    assert terms.terms_hash == _terms().terms_hash
    data = strict_loads(canonical_json(adapter.terms_to_canonical(terms)))
    assert data["refund_mode"] == "quorum_only"
    assert adapter.terms_from_canonical(data) == terms
    assert MONERO_MANIFEST.validate() is None


def test_monero_terms_reject_unknown_fields() -> None:
    data = _terms().to_canonical()
    data["extra"] = True
    with pytest.raises(ValidationError):
        MoneroAdapter().terms_from_canonical(data)
    data = _terms().to_canonical()
    data["chain"]["kind"] = "bitcoin"
    with pytest.raises(ValidationError):
        MoneroAdapter().terms_from_canonical(data)


def test_monero_type_validation() -> None:
    with pytest.raises(ValidationError):
        _address("4" * 94)
    with pytest.raises(ValidationError):
        _address("4" * 94 + "0")
    with pytest.raises(ValidationError):
        MoneroChain(MoneroNetwork.MAINNET, b"\x00" * 32)
    with pytest.raises(ValidationError):
        MoneroFeePolicy(10, 1)
    with pytest.raises(ValidationError):
        MoneroPayout(_address("4" + "A" * 94), -1, 0)
    with pytest.raises(ValidationError):
        MoneroViewKeyPolicy((), transaction_proof_required=False)
    with pytest.raises(ValidationError):
        MoneroViewKeyPolicy((SignerId("buyer"), SignerId("buyer")))
    with pytest.raises(ValidationError):
        MoneroKeyImage(b"\x01" * 32, b"\x02" * 32, 0, 15, b"\x03" * 32)
    with pytest.raises(ValidationError):
        MoneroFundingTarget(_address("4" + "A" * 94), 0, 1)
    with pytest.raises(ValidationError):
        MoneroFundingEvidence(
            b"\x01" * 32,
            0,
            b"\x02" * 32,
            b"\x03" * 32,
            1,
            1,
            None,
        )


def test_monero_terms_validation() -> None:
    with pytest.raises(ValidationError):
        _terms(amount=0)
    with pytest.raises(ValidationError):
        _terms(
            buyer_payout=MoneroPayout(_address("8" + "B" * 94), 0, 0),
            seller_payout=MoneroPayout(_address("8" + "B" * 94), 0, 1),
        )
    with pytest.raises(ValidationError):
        _terms(
            view_key_policy=MoneroViewKeyPolicy(
                (SignerId("buyer"), SignerId("seller"), SignerId("ghost")),
            )
        )
    with pytest.raises(ValidationError):
        _terms(refund_mode=MoneroRefundMode.PRE_SIGNED_UNLOCK)
    with pytest.raises(ValidationError):
        _terms(unlock_time=100)
    signed = _terms(
        refund_mode=MoneroRefundMode.PRE_SIGNED_UNLOCK,
        unlock_time=1_000,
    )
    assert signed.unlock_time == 1_000
    with pytest.raises(ValidationError):
        MoneroMultisigDescriptor(
            _address("4" + "A" * 94),
            _descriptor().signers,
            3,
            16,
            b"\x33" * 32,
        )
    with pytest.raises(ValidationError):
        MoneroMultisigDescriptor(
            _address("4" + "A" * 94),
            _descriptor().signers,
            2,
            15,
            b"\x33" * 32,
        )
    with pytest.raises(ValidationError):
        MoneroMultisigDescriptor(
            _address("4" + "A" * 94),
            (_signer(1, Role.BUYER), _signer(1, Role.BUYER), _signer(3, Role.ARBITER)),
            2,
            16,
            b"\x33" * 32,
        )


def test_monero_funding_and_settlement_types() -> None:
    target = MoneroFundingTarget(_address("4" + "A" * 94), 100, 10)
    assert target.to_canonical()["amount"] == 100
    evidence = MoneroFundingEvidence(
        b"\x01" * 32,
        0,
        b"\x02" * 32,
        b"\x03" * 32,
        100,
        10,
        5,
        proof=b"\x04" * 64,
        mode=MoneroFundingMode.TRANSACTION_PROOF,
    )
    assert len(evidence.evidence_hash) == 32
    ring = tuple(bytes([i + 1]) * 32 for i in range(16))
    context = MoneroRingContext(
        ChainTip(5, b"\x05" * 32, _NOW),
        (ring,),
        (b"\x06" * 32,),
        100,
    )
    assert len(context.context_hash) == 32
    output = MoneroOutput(MoneroPayout(_address("8" + "B" * 94), 0, 1), 100)
    image = _key_image()
    plan = MoneroSettlementPlan(
        b"\x07" * 32,
        (output,),
        1,
        100,
        (image,),
        context.context_hash,
    )
    assert plan.to_canonical()["fee"] == 1
    signed = MoneroSignedTxSet(b"\x08" * 16, b"\x09" * 32, (image,), 100, 1)
    final = MoneroFinalizedSettlement(signed, b"\x09" * 32, (image,), 1, 100)
    assert final.to_canonical()["txid"] == "09" * 32
    with pytest.raises(ValidationError):
        MoneroFinalizedSettlement(signed, b"\x09" * 32, (image, image), 1, 100)
    ack = MoneroRefundAcknowledgement(
        SignerId("seller"),
        b"\x0a" * 32,
        b"\x0b" * 32,
        1,
        100,
        b"\x0c" * 64,
    )
    assert ack.to_canonical()["seller_id"] == "seller"


def test_monero_manifest_and_residual_risks() -> None:
    manifest = MONERO_MANIFEST
    assert manifest.adapter_id == "monero"
    assert manifest.family is ChainFamily.MONERO
    assert manifest.support_tier == 2
    assert manifest.capabilities.funding is VerificationCapability.PARTIAL_OFFLINE
    assert manifest.capabilities.approval is VerificationCapability.PARTIAL_OFFLINE
    assert manifest.capabilities.settlement is VerificationCapability.PARTIAL_OFFLINE
    assert manifest.capabilities.broadcast is VerificationCapability.PARTIAL_OFFLINE
    risks = {risk.risk_id: risk for risk in manifest.residual_risks}
    assert {"R24", "R25", "R26", "R27", "R28"} <= set(risks)
    assert risks["R24"].severity is Severity.CRITICAL
    data = strict_loads(canonical_json(manifest.to_canonical()))
    assert data["residual_risks"][0]["risk_id"] == "R24"
    assert data["capabilities"]["funding"] == "partial_offline"


def test_monero_scope_and_secret_boundaries() -> None:
    for cls in (
        MoneroAddress,
        MoneroMultisigDescriptor,
        MoneroTerms,
        MoneroViewKeyPolicy,
        MoneroFundingEvidence,
    ):
        fields = set(getattr(cls, "__dataclass_fields__", {}))
        assert "private_view_key" not in fields
        assert "private_spend_key" not in fields
        assert "wallet_file" not in fields
    adapter = MoneroAdapter()
    for name in ("finalize", "verify_broadcast"):
        assert not hasattr(adapter, name)
    assert hasattr(adapter, "verify_settlement")


def _copy(data: dict[str, object]) -> dict[str, object]:
    return strict_loads(canonical_json(data))


def _put(data: dict[str, object], path: tuple[str, ...], value: object) -> dict[str, object]:
    cursor = data
    for key in path[:-1]:
        cursor = cursor[key]  # type: ignore[assignment]
    cursor[path[-1]] = value
    return data


def test_monero_type_error_branches() -> None:
    with pytest.raises(ValidationError):
        MoneroAddress("mainnet", b"\x01" * 32, b"\x02" * 32, "4" + "A" * 94)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroChain("mainnet", _GENESIS)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroApprovalKey(b"\x00" * 32)
    with pytest.raises(ValidationError):
        MoneroSigner("buyer", Role.BUYER, b"\x01" * 32, MoneroApprovalKey(b"\x02" * 32))  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroSigner(SignerId("buyer"), "buyer", b"\x01" * 32, MoneroApprovalKey(b"\x02" * 32))  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroSigner(SignerId("buyer"), Role.BUYER, b"\x00" * 32, MoneroApprovalKey(b"\x02" * 32))
    with pytest.raises(ValidationError):
        MoneroSigner(SignerId("buyer"), Role.BUYER, b"\x01" * 32, object())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroMultisigDescriptor(object(), _descriptor().signers, 2, 16, b"\x03" * 32)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroMultisigDescriptor(_descriptor().address, (object(),), 2, 16, b"\x03" * 32)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroFundingTarget(object(), 1, 1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroRingContext(object(), ((b"\x01" * 32,) * 16,), ())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroRingContext(
            ChainTip(1, b"\x01" * 32, _NOW),
            ((b"\x01" * 32,) * 16,),
            (b"\x02" * 31,),
        )
    with pytest.raises(ValidationError):
        MoneroRingContext(
            ChainTip(1, b"\x01" * 32, _NOW),
            ((b"\x01" * 32,) * 16,),
            (),
            -1,
        )
    with pytest.raises(ValidationError):
        MoneroOutput(object(), 1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroSettlementPlan(
            b"\x01" * 32,
            (object(),),  # type: ignore[arg-type]
            1,
            0,
            (_key_image(),),
            b"\x02" * 32,
        )
    with pytest.raises(ValidationError):
        MoneroSettlementPlan(
            b"\x01" * 32,
            (MoneroOutput(_terms().seller_payout, 1),),
            1,
            0,
            (object(),),  # type: ignore[arg-type]
            b"\x02" * 32,
        )
    with pytest.raises(ValidationError):
        MoneroSettlementPlan(
            b"\x01" * 32,
            (MoneroOutput(_terms().seller_payout, 1),),
            1,
            0,
            (_key_image(1), _key_image(1)),
            b"\x02" * 32,
        )
    with pytest.raises(ValidationError):
        MoneroSignedTxSet(b"", b"\x01" * 32, (_key_image(),))
    with pytest.raises(ValidationError):
        MoneroSignedTxSet(b"\x01", b"\x01" * 32, (object(),))  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroSignedTxSet(b"\x01", b"\x01" * 32, (_key_image(1), _key_image(1)))
    with pytest.raises(ValidationError):
        MoneroRefundAcknowledgement("seller", b"\x01" * 32, b"\x02" * 32, 1, 1, b"\x03" * 64)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroFinalizedSettlement(object(), b"\x01" * 32, (_key_image(),), 1, 1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroFinalizedSettlement(
            MoneroSignedTxSet(b"\x01", b"\x01" * 32, (_key_image(),)),
            b"\x02" * 32,
            (_key_image(),),
            1,
            1,
        )
    with pytest.raises(ValidationError):
        MoneroFinalizedSettlement(
            MoneroSignedTxSet(b"\x01", b"\x01" * 32, (_key_image(),)),
            b"\x01" * 32,
            (object(),),  # type: ignore[arg-type]
            1,
            1,
        )
    with pytest.raises(ValidationError):
        MoneroFinalizedSettlement(
            MoneroSignedTxSet(b"\x01", b"\x01" * 32, (_key_image(1),)),
            b"\x01" * 32,
            (_key_image(2),),
            1,
            1,
        )


def test_monero_terms_error_branches() -> None:
    values = _terms().to_canonical()
    for path, value in (
        (("chain",), object()),
        (("multisig",), object()),
        (("buyer_payout",), object()),
        (("seller_payout",), object()),
        (("fee_policy",), object()),
        (("view_key_policy",), object()),
        (("refund_mode",), "bad"),
    ):
        bad = _copy(values)
        _put(bad, path, value)
        with pytest.raises((ValidationError, TermsError)):
            MoneroAdapter().terms_from_canonical(bad)
    no_chain = _copy(values)
    no_chain["chain"] = object()
    with pytest.raises(ValidationError):
        MoneroAdapter().terms_from_canonical(no_chain)
    for path, value in (
        (("multisig", "address", "network"), "bad"),
        (("buyer_payout", "address", "network"), "bad"),
        (("seller_payout", "address", "network"), "bad"),
        (("buyer_payout", "address", "value"), "8" + "B" * 94),
        (("multisig", "signers"), {"bad": 1}),
        (("view_key_policy", "scanner_ids"), {"bad": 1}),
        (("view_key_policy", "coordinator_access"), 1),
        (("view_key_policy", "transaction_proof_required"), 1),
        (("chain", "genesis_hash"), "zz"),
        (("chain", "kind"), "bitcoin"),
        (("refund_mode",), "bad"),
        (("unlock_time",), "bad"),
    ):
        bad = _copy(values)
        _put(bad, path, value)
        with pytest.raises((ValidationError, TermsError)):
            MoneroAdapter().terms_from_canonical(bad)
    bad = _copy(values)
    bad["amount"] = True
    with pytest.raises(ValidationError):
        MoneroAdapter().terms_from_canonical(bad)
    bad = _copy(values)
    bad["chain"]["genesis_hash"] = "gg" * 32
    with pytest.raises(ValidationError):
        MoneroAdapter().terms_from_canonical(bad)
    bad = _copy(values)
    bad["chain"]["network"] = 1
    with pytest.raises(ValidationError):
        MoneroAdapter().terms_from_canonical(bad)
    with pytest.raises(TermsError):
        MoneroAdapter().validate_terms(object())  # type: ignore[arg-type]
    with pytest.raises(TermsError):
        MoneroAdapter().terms_to_canonical(object())  # type: ignore[arg-type]


def test_monero_remaining_validation_branches() -> None:
    chain = MoneroChain(MoneroNetwork.MAINNET, _GENESIS)
    assert chain.family is ChainFamily.MONERO
    assert chain.chain_id == "monero:mainnet"
    with pytest.raises(ValidationError):
        MoneroPayout(object(), 0, 0)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroViewKeyPolicy((object(),))  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroSigner(
            SignerId("buyer"),
            Role.BUYER,
            b"\x01" * 32,
            MoneroApprovalKey(b"\x00" * 32),
        )
    with pytest.raises(ValidationError):
        MoneroMultisigDescriptor(
            _descriptor().address,
            (_signer(1, Role.BUYER), object(), _signer(3, Role.ARBITER)),
            2,
            16,
            b"\x03" * 32,
        )
    duplicate = (
        _signer(1, Role.BUYER),
        _signer(1, Role.SELLER),
        _signer(3, Role.ARBITER),
    )
    with pytest.raises(ValidationError):
        MoneroMultisigDescriptor(
            _descriptor().address,
            duplicate,
            2,
            16,
            b"\x03" * 32,
        )
    duplicate_id = (
        MoneroSigner(
            SignerId("buyer"),
            Role.BUYER,
            b"\x01" * 32,
            MoneroApprovalKey(b"\x11" * 32),
        ),
        MoneroSigner(
            SignerId("buyer"),
            Role.SELLER,
            b"\x02" * 32,
            MoneroApprovalKey(b"\x12" * 32),
        ),
        MoneroSigner(
            SignerId("arbiter"),
            Role.ARBITER,
            b"\x03" * 32,
            MoneroApprovalKey(b"\x13" * 32),
        ),
    )
    with pytest.raises(ValidationError):
        MoneroMultisigDescriptor(
            _descriptor().address,
            duplicate_id,
            2,
            16,
            b"\x03" * 32,
        )
    same_spend = (
        MoneroSigner(
            SignerId("buyer"),
            Role.BUYER,
            b"\x01" * 32,
            MoneroApprovalKey(b"\x11" * 32),
        ),
        MoneroSigner(
            SignerId("seller"),
            Role.SELLER,
            b"\x01" * 32,
            MoneroApprovalKey(b"\x12" * 32),
        ),
        MoneroSigner(
            SignerId("arbiter"),
            Role.ARBITER,
            b"\x03" * 32,
            MoneroApprovalKey(b"\x13" * 32),
        ),
    )
    with pytest.raises(ValidationError):
        MoneroMultisigDescriptor(
            _descriptor().address,
            same_spend,
            2,
            16,
            b"\x03" * 32,
        )
    same_approval = (
        MoneroSigner(
            SignerId("buyer"),
            Role.BUYER,
            b"\x01" * 32,
            MoneroApprovalKey(b"\x11" * 32),
        ),
        MoneroSigner(
            SignerId("seller"),
            Role.SELLER,
            b"\x02" * 32,
            MoneroApprovalKey(b"\x11" * 32),
        ),
        MoneroSigner(
            SignerId("arbiter"),
            Role.ARBITER,
            b"\x03" * 32,
            MoneroApprovalKey(b"\x13" * 32),
        ),
    )
    with pytest.raises(ValidationError):
        MoneroMultisigDescriptor(
            _descriptor().address,
            same_approval,
            2,
            16,
            b"\x03" * 32,
        )
    with pytest.raises(ValidationError):
        MoneroTerms(
            object(),  # type: ignore[arg-type]
            _descriptor(),
            MoneroPayout(_address("4" + "A" * 94), 0, 0),
            MoneroPayout(_address("8" + "B" * 94), 0, 1),
            1,
            MoneroFeePolicy(1, 2),
            MoneroViewKeyPolicy(()),
        )
    with pytest.raises(ValidationError):
        MoneroTerms(
            chain,
            object(),  # type: ignore[arg-type]
            MoneroPayout(_address("4" + "A" * 94), 0, 0),
            MoneroPayout(_address("8" + "B" * 94), 0, 1),
            1,
            MoneroFeePolicy(1, 2),
            MoneroViewKeyPolicy(()),
        )
    with pytest.raises(ValidationError):
        MoneroTerms(
            chain,
            _descriptor(),
            object(),  # type: ignore[arg-type]
            MoneroPayout(_address("8" + "B" * 94), 0, 1),
            1,
            MoneroFeePolicy(1, 2),
            MoneroViewKeyPolicy(()),
        )
    with pytest.raises(ValidationError):
        MoneroTerms(
            chain,
            _descriptor(),
            MoneroPayout(_address("4" + "A" * 94), 0, 0),
            object(),  # type: ignore[arg-type]
            1,
            MoneroFeePolicy(1, 2),
            MoneroViewKeyPolicy(()),
        )
    with pytest.raises(ValidationError):
        MoneroTerms(
            chain,
            _descriptor(),
            MoneroPayout(_address("4" + "A" * 94), 0, 0),
            MoneroPayout(_address("8" + "B" * 94), 0, 1),
            1,
            object(),  # type: ignore[arg-type]
            MoneroViewKeyPolicy(()),
        )
    with pytest.raises(ValidationError):
        MoneroTerms(
            chain,
            _descriptor(),
            MoneroPayout(_address("4" + "A" * 94), 0, 0),
            MoneroPayout(_address("8" + "B" * 94), 0, 1),
            1,
            MoneroFeePolicy(1, 2),
            object(),  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError):
        MoneroTerms(
            chain,
            _descriptor(),
            MoneroPayout(_address("4" + "A" * 94), 0, 0),
            MoneroPayout(_address("8" + "B" * 94), 0, 1),
            1,
            MoneroFeePolicy(1, 2),
            MoneroViewKeyPolicy(()),
            "bad",  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError):
        _terms(multisig=_descriptor(MoneroNetwork.TESTNET))
    with pytest.raises(ValidationError):
        _terms(buyer_payout=MoneroPayout(_address("4" + "A" * 94, MoneroNetwork.TESTNET), 0, 0))
    with pytest.raises(ValidationError):
        _terms(seller_payout=MoneroPayout(_address("8" + "B" * 94, MoneroNetwork.TESTNET), 0, 1))
    attested = MoneroFundingEvidence(
        b"\x01" * 32,
        0,
        b"\x02" * 32,
        b"\x03" * 32,
        1,
        1,
        None,
        attestation=b"\x04" * 64,
    )
    assert attested.proof is None
    ring = tuple(bytes([i + 1]) * 32 for i in range(16))
    assert MoneroRingContext(
        ChainTip(1, b"\x01" * 32, _NOW),
        (ring,),
        (),
        None,
    ).unlock_height is None


class _FundingVerifier:
    def verify(self, terms: object, evidence: object, context: object) -> None:
        return None


def _funding_context(now: datetime = _NOW) -> EvidenceContext:
    return EvidenceContext(now, ChainTip(10, b"\x01" * 32, now))


def _evidence(
    mode: MoneroFundingMode = MoneroFundingMode.TRANSACTION_PROOF,
    **changes: object,
) -> MoneroFundingEvidence:
    values = {
        "txid": b"\x02" * 32,
        "output_index": 0,
        "output_key": b"\x03" * 32,
        "commitment": b"\x04" * 32,
        "amount": 1_000_000,
        "confirmations": 6,
        "block_height": 5,
        "proof": b"\x05" * 64,
        "attestation": None,
        "mode": mode,
    }
    values.update(changes)
    if values["mode"] is not MoneroFundingMode.TRANSACTION_PROOF:
        if "proof" not in changes:
            values["proof"] = None
        if "attestation" not in changes:
            values["attestation"] = b"\x06" * 64
    return MoneroFundingEvidence(**values)  # type: ignore[arg-type]


def _approval_context(
    terms: MoneroTerms,
    key_image: bytes,
    **changes: object,
) -> MoneroApprovalContext:
    values = {
        "chain": terms.chain,
        "escrow_id": EscrowId(b"\x01" * 32),
        "terms_hash": terms.terms_hash,
        "proposal_id": ProposalId(b"\x02" * 32),
        "payload_hash": b"\x03" * 32,
        "key_image": key_image,
        "unlock_time": terms.unlock_time,
        "plan_key_images": (key_image,),
        "adapter_id": "monero",
        "adapter_version": "3.0",
    }
    values.update(changes)
    return MoneroApprovalContext(**values)  # type: ignore[arg-type]


def test_monero_funding_modes() -> None:
    terms = _terms()
    adapter = MoneroAdapter()
    context = _funding_context()
    verifier = _FundingVerifier()
    proof = _evidence()
    assert adapter.verify_funding(terms, proof, context, verifier=verifier) == proof
    scan = _evidence(
        MoneroFundingMode.ATTESTED_SCAN,
        proof=None,
        attestation=b"\x06" * 64,
    )
    with pytest.raises(VerificationError):
        adapter.verify_funding(terms, scan, context, verifier=verifier)
    external = _evidence(
        MoneroFundingMode.EXTERNAL_VERIFIER,
        proof=None,
        attestation=b"\x07" * 64,
    )
    with pytest.raises(VerificationError):
        adapter.verify_funding(terms, external, context, verifier=verifier)
    permissive = _terms(
        view_key_policy=MoneroViewKeyPolicy(
            (SignerId("buyer"),),
            transaction_proof_required=False,
            attestation_required=False,
        )
    )
    assert adapter.verify_funding(permissive, scan, context, verifier=verifier) == scan
    assert (
        adapter.verify_funding(permissive, external, context, verifier=verifier)
        == external
    )


def test_monero_funding_rejects_bad_evidence() -> None:
    terms = _terms()
    adapter = MoneroAdapter()
    context = _funding_context()
    with pytest.raises(ValidationError):
        _evidence(MoneroFundingMode.TRANSACTION_PROOF, proof=None)
    with pytest.raises(ValidationError):
        _evidence(MoneroFundingMode.ATTESTED_SCAN, proof=b"\x01" * 64)
    with pytest.raises(VerificationError):
        adapter.verify_funding(terms, _evidence(proof=b"\x01" * 63), context)
    with pytest.raises(VerificationError):
        adapter.verify_funding(
            terms,
            _evidence(MoneroFundingMode.ATTESTED_SCAN, proof=None, attestation=b"\x01" * 63),
            context,
        )
    with pytest.raises(VerificationError):
        adapter.verify_funding(terms, _evidence(amount=999_999), context)
    with pytest.raises(VerificationError):
        adapter.verify_funding(terms, _evidence(amount=1_000_001), context)
    with pytest.raises(VerificationError):
        adapter.verify_funding(terms, _evidence(confirmations=0), context)
    with pytest.raises(VerificationError):
        adapter.verify_funding(terms, _evidence(block_height=10, confirmations=2), context)
    with pytest.raises(FreshnessError):
        adapter.verify_funding(
            terms,
            _evidence(),
            EvidenceContext(_NOW, ChainTip(10, b"\x01" * 32, _NOW - timedelta(hours=2))),
        )
    with pytest.raises(FreshnessError):
        adapter.verify_funding(
            terms,
            _evidence(),
            EvidenceContext(_NOW, ChainTip(10, b"\x01" * 32, _NOW + timedelta(seconds=1))),
        )
    with pytest.raises(FreshnessError):
        adapter.verify_funding(terms, _evidence(), EvidenceContext(_NOW))
    with pytest.raises(FreshnessError):
        adapter.verify_funding(terms, _evidence(block_height=11), context)
    with pytest.raises(ValidationError):
        adapter.verify_funding(object(), _evidence(), context)  # type: ignore[arg-type]


def test_monero_approval_verification() -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    terms = _terms()
    key_image = b"\x08" * 32
    private = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
    key = MoneroApprovalKey(private.public_key().public_bytes_raw())
    context = _approval_context(terms, key_image)
    signature = private.sign(context.digest())
    approval = MoneroApproval(
        SignerId("buyer"),
        signature,
        key_image,
    )
    assert verify_approval(approval, key, context) is None
    assert MoneroAdapter().verify_approval(approval, key, context) is None
    body = strict_loads(context.message().decode())
    assert body["domain"] == "multisig_escrow.monero.approval.v1"
    assert body["key_image"] == key_image.hex()
    assert body["unlock_time"] is None


def test_monero_approval_rejects_bad_inputs() -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    terms = _terms()
    key_image = b"\x08" * 32
    private = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
    other = Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)
    key = MoneroApprovalKey(private.public_key().public_bytes_raw())
    other_key = MoneroApprovalKey(other.public_key().public_bytes_raw())
    context = _approval_context(terms, key_image)
    signature = private.sign(context.digest())
    approval = MoneroApproval(
        SignerId("buyer"),
        signature,
        key_image,
    )
    with pytest.raises(SignatureError):
        verify_approval(approval, other_key, context)
    with pytest.raises(SignatureError):
        verify_approval(
            MoneroApproval(
                SignerId("buyer"),
                signature,
                b"\x09" * 32,
            ),
            key,
            context,
        )
    with pytest.raises(SignatureError):
        verify_approval(
            approval,
            key,
            _approval_context(terms, key_image, payload_hash=b"\x0a" * 32),
        )
    with pytest.raises(ValidationError):
        MoneroApproval(
            SignerId("buyer"),
            b"\x01" * 63,
            key_image,
        )
    with pytest.raises(ValidationError):
        _approval_context(terms, key_image, plan_key_images=(b"\x09" * 32,))
    with pytest.raises(ValidationError):
        _approval_context(terms, key_image, plan_key_images=(key_image, key_image))
    with pytest.raises(ValidationError):
        MoneroApprovalContext(
            terms.chain,
            EscrowId(b"\x01" * 32),
            terms.terms_hash,
            ProposalId(b"\x02" * 32),
            b"\x03" * 32,
            b"\x00" * 32,
            None,
            (),
        )


def test_monero_phase2_error_branches() -> None:
    terms = _terms()
    context = _approval_context(terms, b"\x08" * 32)
    with pytest.raises(ValidationError):
        MoneroApprovalContext(
            object(),  # type: ignore[arg-type]
            EscrowId(b"\x01" * 32),
            terms.terms_hash,
            ProposalId(b"\x02" * 32),
            b"\x03" * 32,
            b"\x04" * 32,
            None,
        )
    with pytest.raises(ValidationError):
        MoneroApprovalContext(
            terms.chain,
            object(),  # type: ignore[arg-type]
            terms.terms_hash,
            ProposalId(b"\x02" * 32),
            b"\x03" * 32,
            b"\x04" * 32,
            None,
        )
    with pytest.raises(ValidationError):
        MoneroApprovalContext(
            terms.chain,
            EscrowId(b"\x01" * 32),
            terms.terms_hash,
            object(),  # type: ignore[arg-type]
            b"\x03" * 32,
            b"\x04" * 32,
            None,
        )
    with pytest.raises(ValidationError):
        MoneroApprovalContext(
            terms.chain,
            EscrowId(b"\x01" * 32),
            terms.terms_hash,
            ProposalId(b"\x02" * 32),
            b"\x03" * 32,
            b"\x04" * 32,
            -1,
        )
    with pytest.raises(ValidationError):
        _approval_context(terms, b"\x08" * 32, adapter_id="")
    with pytest.raises(ValidationError):
        _approval_context(terms, b"\x08" * 32, adapter_version="")
    with pytest.raises(ValidationError):
        MoneroApproval(
            object(),
            b"\x01" * 64,
            b"\x02" * 32,
        )  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroApproval(
            SignerId("buyer"),
            b"\x01" * 64,
            b"\x00" * 32,
        )
    with pytest.raises(ValidationError):
        verify_approval(object(), object(), object())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        verify_approval(
            MoneroApproval(
                SignerId("buyer"),
                b"\x01" * 64,
                b"\x02" * 32,
            ),
            object(),  # type: ignore[arg-type]
            context,
        )
    with pytest.raises(ValidationError):
        verify_approval(
            MoneroApproval(
                SignerId("buyer"),
                b"\x01" * 64,
                b"\x02" * 32,
            ),
            MoneroApprovalKey(b"\x02" * 32),
            object(),  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError):
        MoneroFundingEvidence(
            b"\x01" * 32,
            0,
            b"\x02" * 32,
            b"\x03" * 32,
            1,
            1,
            None,
            proof=b"\x04" * 64,
            mode="bad",  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError):
        MoneroKeyImage(b"\x00" * 32, b"\x01" * 32, 0, 16, b"\x02" * 32)
    adapter = MoneroAdapter()
    with pytest.raises(TermsError):
        adapter.funding_target(object())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        adapter.verify_funding(terms, object(), _funding_context())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        adapter.verify_funding(terms, _evidence(), object())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        adapter.verify_funding(
            terms,
            _evidence(),
            _funding_context(),
            max_age=timedelta(seconds=-1),
        )


def _pre_signed_setup():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seller_private = Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)
    seller_key = MoneroApprovalKey(seller_private.public_key().public_bytes_raw())
    seller = MoneroSigner(
        SignerId("seller"),
        Role.SELLER,
        b"\x02" * 32,
        seller_key,
    )
    base = _descriptor()
    descriptor = MoneroMultisigDescriptor(
        base.address,
        (base.signers[0], seller, base.signers[2]),
        2,
        16,
        b"\x33" * 32,
    )
    terms = _terms(
        multisig=descriptor,
        refund_mode=MoneroRefundMode.PRE_SIGNED_UNLOCK,
        unlock_time=1_000,
    )
    image = _key_image(8)
    plan = MoneroSettlementPlan(
        b"\x10" * 32,
        (MoneroOutput(terms.buyer_payout, terms.amount - 10),),
        10,
        1_000,
        (image,),
        b"\x11" * 32,
    )
    return terms, seller_private, seller_key, image, plan


def test_monero_refund_acknowledgement() -> None:
    terms, private, key, image, plan = _pre_signed_setup()
    escrow_id = EscrowId(b"\x01" * 32)
    context = MoneroRefundAcknowledgementContext(
        terms.chain,
        escrow_id,
        terms.terms_hash,
        plan.unsigned_tx_set_hash,
        image.key_image,
        plan.fee,
        plan.unlock_time,
        SignerId("seller"),
    )
    ack = MoneroRefundAcknowledgement(
        SignerId("seller"),
        plan.unsigned_tx_set_hash,
        image.key_image,
        plan.fee,
        plan.unlock_time,
        private.sign(context.digest()),
    )
    assert verify_refund_acknowledgement(ack, key, context) is None
    adapter = MoneroAdapter()
    assert adapter.verify_refund_acknowledgement(terms, plan, ack, escrow_id) is None
    assert (
        adapter.validate_settlement_plan(
            terms,
            plan,
            SettlementAction.REFUND,
            escrow_id,
            ack,
        )
        == plan
    )


def test_monero_refund_acknowledgement_rejects_bad_inputs() -> None:
    terms, private, key, image, plan = _pre_signed_setup()
    escrow_id = EscrowId(b"\x01" * 32)
    context = MoneroRefundAcknowledgementContext(
        terms.chain,
        escrow_id,
        terms.terms_hash,
        plan.unsigned_tx_set_hash,
        image.key_image,
        plan.fee,
        plan.unlock_time,
        SignerId("seller"),
    )
    ack = MoneroRefundAcknowledgement(
        SignerId("seller"),
        plan.unsigned_tx_set_hash,
        image.key_image,
        plan.fee,
        plan.unlock_time,
        private.sign(context.digest()),
    )
    adapter = MoneroAdapter()
    with pytest.raises(SettlementError):
        adapter.validate_settlement_plan(
            terms,
            plan,
            SettlementAction.REFUND,
            escrow_id,
        )
    with pytest.raises(SignatureError):
        adapter.verify_refund_acknowledgement(
            terms,
            plan,
            replace(ack, key_image=b"\x09" * 32),
            escrow_id,
        )
    with pytest.raises(SignatureError):
        adapter.verify_refund_acknowledgement(
            terms,
            plan,
            replace(ack, seller_id=SignerId("buyer")),
            escrow_id,
        )
    with pytest.raises(SignatureError):
        adapter.verify_refund_acknowledgement(
            terms,
            plan,
            replace(ack, fee=11),
            escrow_id,
        )
    with pytest.raises(SignatureError):
        adapter.verify_refund_acknowledgement(
            terms,
            plan,
            replace(ack, unlock_time=999),
            escrow_id,
        )
    with pytest.raises(SignatureError):
        adapter.verify_refund_acknowledgement(
            terms,
            plan,
            replace(ack, signature=b"\x00" * 64),
            escrow_id,
        )
    with pytest.raises(ValidationError):
        MoneroRefundAcknowledgementContext(
            terms.chain,
            escrow_id,
            terms.terms_hash,
            plan.unsigned_tx_set_hash,
            b"\x00" * 32,
            plan.fee,
            plan.unlock_time,
            SignerId("seller"),
        )
    with pytest.raises(ValidationError):
        MoneroRefundAcknowledgement(
            object(),  # type: ignore[arg-type]
            plan.unsigned_tx_set_hash,
            image.key_image,
            plan.fee,
            plan.unlock_time,
            b"\x01" * 64,
        )


def test_monero_plan_structure_validation() -> None:
    terms, private, key, image, plan = _pre_signed_setup()
    escrow_id = EscrowId(b"\x01" * 32)
    adapter = MoneroAdapter()
    release_output = MoneroOutput(terms.seller_payout, terms.amount - 10)
    release = MoneroSettlementPlan(
        b"\x12" * 32,
        (release_output,),
        10,
        0,
        (image,),
        b"\x13" * 32,
    )
    assert (
        adapter.validate_plan(
            terms,
            release,
            SettlementAction.RELEASE,
            escrow_id,
        )
        == release
    )
    with pytest.raises(SettlementError):
        adapter.validate_plan(
            terms,
            MoneroSettlementPlan(
                b"\x12" * 32,
                (MoneroOutput(terms.buyer_payout, terms.amount - 10),),
                10,
                0,
                (image,),
                b"\x13" * 32,
            ),
            SettlementAction.RELEASE,
            escrow_id,
        )
    with pytest.raises(SettlementError):
        adapter.validate_plan(
            terms,
            MoneroSettlementPlan(
                b"\x12" * 32,
                (release_output,),
                10_000,
                0,
                (image,),
                b"\x13" * 32,
            ),
            SettlementAction.RELEASE,
            escrow_id,
        )
    with pytest.raises(SettlementError):
        adapter.validate_plan(
            terms,
            MoneroSettlementPlan(
                b"\x12" * 32,
                (release_output,),
                10,
                1,
                (image,),
                b"\x13" * 32,
            ),
            SettlementAction.RELEASE,
            escrow_id,
        )
    with pytest.raises(SignatureError):
        adapter.validate_plan(
            terms,
            release,
            SettlementAction.RELEASE,
            escrow_id,
            None,
            (
                MoneroApproval(
                    SignerId("buyer"),
                    b"\x01" * 64,
                    b"\x09" * 32,
                ),
            ),
        )
    with pytest.raises(ValidationError):
        adapter.validate_plan(
            terms,
            release,
            SettlementAction.RELEASE,
            escrow_id,
            None,
            (object(),),  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError):
        MoneroSettlementPlan(b"\x01" * 32, (), 0, 0, (image,), b"\x02" * 32)
    with pytest.raises(ValidationError):
        MoneroSettlementPlan(
            b"\x01" * 32,
            (release_output,),
            0,
            0,
            (image, image),
            b"\x02" * 32,
        )
    with pytest.raises(ValidationError):
        MoneroSettlementPlan(
            b"\x01" * 32,
            (release_output,),
            -1,
            0,
            (image,),
            b"\x02" * 32,
        )
    with pytest.raises(ValidationError):
        MoneroSettlementPlan(
            b"\x01" * 32,
            (release_output,),
            0,
            -1,
            (image,),
            b"\x02" * 32,
        )


def test_monero_refund_error_branches() -> None:
    terms, private, key, image, plan = _pre_signed_setup()
    escrow_id = EscrowId(b"\x01" * 32)
    context = MoneroRefundAcknowledgementContext(
        terms.chain,
        escrow_id,
        terms.terms_hash,
        plan.unsigned_tx_set_hash,
        image.key_image,
        plan.fee,
        plan.unlock_time,
        SignerId("seller"),
    )
    ack = MoneroRefundAcknowledgement(
        SignerId("seller"),
        plan.unsigned_tx_set_hash,
        image.key_image,
        plan.fee,
        plan.unlock_time,
        private.sign(context.digest()),
    )
    adapter = MoneroAdapter()
    with pytest.raises(ValidationError):
        MoneroRefundAcknowledgementContext(
            object(),  # type: ignore[arg-type]
            escrow_id,
            terms.terms_hash,
            plan.unsigned_tx_set_hash,
            image.key_image,
            plan.fee,
            plan.unlock_time,
            SignerId("seller"),
        )
    with pytest.raises(ValidationError):
        MoneroRefundAcknowledgementContext(
            terms.chain,
            object(),  # type: ignore[arg-type]
            terms.terms_hash,
            plan.unsigned_tx_set_hash,
            image.key_image,
            plan.fee,
            plan.unlock_time,
            SignerId("seller"),
        )
    with pytest.raises(ValidationError):
        MoneroRefundAcknowledgementContext(
            terms.chain,
            escrow_id,
            terms.terms_hash,
            plan.unsigned_tx_set_hash,
            b"\x00" * 32,
            plan.fee,
            plan.unlock_time,
            SignerId("seller"),
        )
    with pytest.raises(ValidationError):
        MoneroRefundAcknowledgementContext(
            terms.chain,
            escrow_id,
            terms.terms_hash,
            plan.unsigned_tx_set_hash,
            image.key_image,
            plan.fee,
            0,
            SignerId("seller"),
        )
    with pytest.raises(ValidationError):
        verify_refund_acknowledgement(object(), key, context)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        verify_refund_acknowledgement(ack, object(), context)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        verify_refund_acknowledgement(ack, key, object())  # type: ignore[arg-type]
    with pytest.raises(SignatureError):
        verify_refund_acknowledgement(replace(ack, refund_hash=b"\x09" * 32), key, context)
    with pytest.raises(SignatureError):
        verify_refund_acknowledgement(replace(ack, fee=11), key, context)
    with pytest.raises(SignatureError):
        verify_refund_acknowledgement(replace(ack, unlock_time=999), key, context)
    with pytest.raises(ValidationError):
        adapter.verify_refund_acknowledgement(
            object(),  # type: ignore[arg-type]
            plan,
            ack,
            escrow_id,
        )
    with pytest.raises(ValidationError):
        adapter.verify_refund_acknowledgement(
            terms,
            object(),  # type: ignore[arg-type]
            ack,
            escrow_id,
        )
    with pytest.raises(ValidationError):
        adapter.verify_refund_acknowledgement(
            terms,
            plan,
            object(),  # type: ignore[arg-type]
            escrow_id,
        )
    with pytest.raises(SettlementError):
        adapter.verify_refund_acknowledgement(
            _terms(),
            plan,
            ack,
            escrow_id,
        )


def test_monero_plan_error_branches() -> None:
    terms, private, key, image, plan = _pre_signed_setup()
    escrow_id = EscrowId(b"\x01" * 32)
    adapter = MoneroAdapter()
    with pytest.raises(ValidationError):
        adapter.validate_settlement_plan(
            object(),  # type: ignore[arg-type]
            plan,
            SettlementAction.RELEASE,
            escrow_id,
        )
    with pytest.raises(ValidationError):
        adapter.validate_settlement_plan(
            terms,
            object(),  # type: ignore[arg-type]
            SettlementAction.RELEASE,
            escrow_id,
        )
    with pytest.raises(ValidationError):
        adapter.validate_settlement_plan(
            terms,
            plan,
            object(),  # type: ignore[arg-type]
            escrow_id,
        )
    context = MoneroRefundAcknowledgementContext(
        terms.chain,
        escrow_id,
        terms.terms_hash,
        plan.unsigned_tx_set_hash,
        image.key_image,
        plan.fee,
        plan.unlock_time,
        SignerId("seller"),
    )
    ack = MoneroRefundAcknowledgement(
        SignerId("seller"),
        plan.unsigned_tx_set_hash,
        image.key_image,
        plan.fee,
        plan.unlock_time,
        private.sign(context.digest()),
    )
    with pytest.raises(SettlementError):
        adapter.validate_settlement_plan(
            terms,
            plan,
            SettlementAction.RELEASE,
            escrow_id,
            ack,
        )
    bad_unlock = MoneroSettlementPlan(
        plan.unsigned_tx_set_hash,
        plan.outputs,
        plan.fee,
        999,
        plan.key_images,
        plan.ring_context_hash,
    )
    with pytest.raises(SettlementError):
        adapter.validate_settlement_plan(
            terms,
            bad_unlock,
            SettlementAction.REFUND,
            escrow_id,
            ack,
        )
    quorum = _terms()
    quorum_plan = MoneroSettlementPlan(
        plan.unsigned_tx_set_hash,
        (MoneroOutput(quorum.buyer_payout, quorum.amount),),
        plan.fee,
        0,
        plan.key_images,
        plan.ring_context_hash,
    )
    with pytest.raises(SettlementError):
        adapter.validate_settlement_plan(
            quorum,
            MoneroSettlementPlan(
                plan.unsigned_tx_set_hash,
                quorum_plan.outputs,
                plan.fee,
                1,
                plan.key_images,
                plan.ring_context_hash,
            ),
            SettlementAction.REFUND,
            escrow_id,
        )
    with pytest.raises(SettlementError):
        adapter.validate_settlement_plan(
            quorum,
            quorum_plan,
            SettlementAction.REFUND,
            escrow_id,
            ack,
        )


def _signed_setup():
    terms = _terms()
    image = _key_image(8)
    output = MoneroSignedOutput(
        terms.seller_payout,
        terms.amount - 10,
        b"\x20" * 32,
        b"\x21" * 32,
    )
    plan = MoneroSettlementPlan(
        b"\x10" * 32,
        (MoneroOutput(terms.seller_payout, terms.amount - 10),),
        10,
        0,
        (image,),
        b"\x11" * 32,
        (
            MoneroOutputBinding(
                output.output_key,
                output.commitment,
            ),
        ),
    )
    signed = MoneroSignedTxSet(
        b"\x30" * 16,
        b"\x31" * 32,
        (image,),
        0,
        10,
        (output,),
    )
    return terms, plan, signed, output


def test_monero_signed_tx_set_structure() -> None:
    terms, plan, signed, output = _signed_setup()
    adapter = MoneroAdapter()
    assert adapter.verify_signed_tx_set(terms, plan, signed) == signed
    assert adapter.verify_signed_transaction(terms, plan, signed) == signed
    data = strict_loads(canonical_json(signed.to_canonical()))
    loaded = adapter.signed_tx_set_from_canonical(data)
    assert loaded == signed
    assert loaded.outputs[0] == output


def test_monero_signed_tx_set_adversarial() -> None:
    terms, plan, signed, output = _signed_setup()
    adapter = MoneroAdapter()
    with pytest.raises(SettlementError):
        adapter.verify_signed_tx_set(
            terms,
            plan,
            replace(signed, outputs=(replace(output, amount=1),)),
        )
    with pytest.raises(SettlementError):
        adapter.verify_signed_tx_set(
            terms,
            plan,
            replace(signed, outputs=(replace(output, payout=terms.buyer_payout),)),
        )
    with pytest.raises(SettlementError):
        adapter.verify_signed_tx_set(
            terms,
            plan,
            replace(signed, outputs=(output, output)),
        )
    with pytest.raises(SettlementError):
        adapter.verify_signed_tx_set(
            terms,
            plan,
            replace(signed, outputs=()),
        )
    with pytest.raises(SignatureError):
        adapter.verify_signed_tx_set(
            terms,
            plan,
            replace(signed, key_images=(_key_image(9),)),
        )
    with pytest.raises(SignatureError):
        adapter.verify_signed_tx_set(
            terms,
            plan,
            replace(signed, key_images=(_key_image(8), _key_image(9))),
        )
    with pytest.raises(SettlementError):
        adapter.verify_signed_tx_set(
            terms,
            plan,
            replace(signed, fee=11),
        )
    with pytest.raises(SettlementError):
        adapter.verify_signed_tx_set(
            terms,
            plan,
            replace(signed, fee=10_000),
        )
    with pytest.raises(SettlementError):
        adapter.verify_signed_tx_set(
            terms,
            plan,
            replace(signed, unlock_time=1),
        )


def test_monero_signed_tx_set_malformed() -> None:
    terms, plan, signed, output = _signed_setup()
    adapter = MoneroAdapter()
    data = signed.to_canonical()
    data["extra"] = 1
    with pytest.raises(ValidationError):
        adapter.signed_tx_set_from_canonical(data)
    data = signed.to_canonical()
    data["raw"] = "0"
    with pytest.raises(ValidationError):
        adapter.signed_tx_set_from_canonical(data)
    data = signed.to_canonical()
    data["key_images"] = {}
    with pytest.raises(ValidationError):
        adapter.signed_tx_set_from_canonical(data)
    data = signed.to_canonical()
    data["outputs"] = {}
    with pytest.raises(ValidationError):
        adapter.signed_tx_set_from_canonical(data)
    with pytest.raises(ValidationError):
        MoneroSignedTxSet(b"\x01", b"\x02" * 32, (object(),))  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroSignedOutput(terms.seller_payout, 0, b"\x20" * 32, b"\x21" * 32)
    with pytest.raises(ValidationError):
        MoneroSignedOutput(terms.seller_payout, 1, b"\x20" * 31, b"\x21" * 32)
    with pytest.raises(ValidationError):
        adapter.verify_signed_tx_set(object(), plan, signed)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        adapter.verify_signed_tx_set(terms, object(), signed)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        adapter.verify_signed_tx_set(terms, plan, object())  # type: ignore[arg-type]


def test_monero_phase4_error_branches() -> None:
    terms, plan, signed, output = _signed_setup()
    adapter = MoneroAdapter()
    with pytest.raises(ValidationError):
        MoneroSignedOutput(object(), 1, b"\x01" * 32, b"\x02" * 32)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MoneroSignedTxSet(
            b"\x01",
            b"\x02" * 32,
            (_key_image(),),
            0,
            0,
            (object(),),  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError):
        MoneroFinalizedSettlement(
            MoneroSignedTxSet(b"\x01", b"\x02" * 32, (_key_image(),), 0, 0),
            b"\x02" * 32,
            (_key_image(),),
            1,
            0,
        )
    with pytest.raises(ValidationError):
        MoneroFinalizedSettlement(
            MoneroSignedTxSet(b"\x01", b"\x02" * 32, (_key_image(),), 0, 0),
            b"\x02" * 32,
            (_key_image(),),
            0,
            1,
        )
    data = signed.to_canonical()
    data["raw"] = "gg"
    with pytest.raises(ValidationError):
        adapter.signed_tx_set_from_canonical(data)
    assert adapter.verify_funding(
        terms,
        _evidence(block_height=None),
        _funding_context(),
        verifier=_FundingVerifier(),
    )
    with pytest.raises(SettlementError):
        adapter.validate_settlement_plan(
            terms,
            plan,
            SettlementAction.RELEASE,
            EscrowId(b"\x01" * 32),
            MoneroRefundAcknowledgement(
                SignerId("seller"),
                plan.unsigned_tx_set_hash,
                _key_image(8).key_image,
                plan.fee,
                1,
                b"\x01" * 64,
            ),
        )
    quorum = _terms()
    quorum_plan = MoneroSettlementPlan(
        b"\x01" * 32,
        (MoneroOutput(quorum.buyer_payout, quorum.amount),),
        10,
        0,
        (_key_image(8),),
        b"\x02" * 32,
    )
    with pytest.raises(SettlementError):
        adapter.validate_settlement_plan(
            quorum,
            quorum_plan,
            SettlementAction.REFUND,
            EscrowId(b"\x01" * 32),
            MoneroRefundAcknowledgement(
                SignerId("seller"),
                b"\x01" * 32,
                _key_image(8).key_image,
                10,
                1,
                b"\x01" * 64,
            ),
        )
    pre, private, key, image, pre_plan = _pre_signed_setup()
    context = MoneroRefundAcknowledgementContext(
        pre.chain,
        EscrowId(b"\x01" * 32),
        pre.terms_hash,
        pre_plan.unsigned_tx_set_hash,
        image.key_image,
        pre_plan.fee,
        pre_plan.unlock_time,
        SignerId("seller"),
    )
    ack = MoneroRefundAcknowledgement(
        SignerId("seller"),
        pre_plan.unsigned_tx_set_hash,
        image.key_image,
        pre_plan.fee,
        pre_plan.unlock_time,
        private.sign(context.digest()),
    )
    with pytest.raises(SignatureError):
        adapter.verify_refund_acknowledgement(
            pre,
            pre_plan,
            replace(ack, refund_hash=b"\x09" * 32),
            EscrowId(b"\x01" * 32),
        )


def test_monero_build_release_and_refund() -> None:
    terms = _terms()
    image = replace(_key_image(8), unsigned_tx_hash=b"\x10" * 32)
    params = MoneroReleaseParams(
        (image,),
        10,
        b"\x11" * 32,
        b"\x10" * 32,
    )
    adapter = MoneroAdapter()
    plan = adapter.build_release(terms, params)
    assert plan.outputs[0].payout == terms.seller_payout
    assert plan.outputs[0].amount == terms.amount - 10
    assert plan.fee == 10
    assert plan.unlock_time == 0
    signed = MoneroSignedTxSet(
        b"\x30" * 16,
        b"\x31" * 32,
        (image,),
        0,
        10,
        (
            MoneroSignedOutput(
                terms.seller_payout,
                terms.amount - 10,
                b"\x20" * 32,
                b"\x21" * 32,
            ),
        ),
    )
    assert adapter.verify_signed_tx_set(terms, plan, signed) == signed
    assert (
        adapter.validate_plan(
            terms,
            plan,
            SettlementAction.RELEASE,
            EscrowId(b"\x01" * 32),
        )
        == plan
    )
    with pytest.raises(SettlementError):
        adapter.build_release(
            terms,
            MoneroReleaseParams(
                (image,),
                10_000,
                b"\x11" * 32,
                b"\x10" * 32,
            ),
        )
    with pytest.raises(SettlementError):
        adapter.build_release(
            terms,
            MoneroReleaseParams(
                (image,),
                10,
                b"\x11" * 32,
                b"\x12" * 32,
            ),
        )
    with pytest.raises(ValidationError):
        MoneroReleaseParams(
            (),
            10,
            b"\x11" * 32,
            b"\x12" * 32,
        )
    change = adapter.build_release(
        terms,
        MoneroReleaseParams(
            (image,),
            10,
            b"\x11" * 32,
            b"\x10" * 32,
            5,
        ),
    )
    assert change.outputs[1].amount == 5
    assert change.outputs[0].amount == terms.amount - 15
    refund_terms = _terms(
        refund_mode=MoneroRefundMode.PRE_SIGNED_UNLOCK,
        unlock_time=1_000,
    )
    refund = adapter.build_refund(
        refund_terms,
        MoneroRefundParams(
            (image,),
            10,
            b"\x11" * 32,
            b"\x10" * 32,
        ),
    )
    assert refund.outputs[0].payout == refund_terms.buyer_payout
    assert refund.unlock_time == 1_000
