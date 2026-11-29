from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest

from multisig_escrow.core import (
    ConfirmationPolicy,
    EscrowId,
    FeePolicy,
    PolicyError,
    QuorumPolicy,
    RecoveryPolicy,
    Role,
    Signer,
    SignerId,
    TermsError,
    ValidationError,
)
from tests.fakes import (
    FUNDING,
    NOW,
    SETTLEMENT,
    FakeAsset,
    FakeChain,
    FakeDelay,
    FakeKey,
    FakePayout,
    FakeTimelock,
    make_terms,
    signers,
)


def test_create_defaults() -> None:
    terms = make_terms()
    assert terms.threshold == 2
    expected = QuorumPolicy(
        2,
        (SignerId("buyer"), SignerId("seller"), SignerId("arbiter")),
    )
    assert terms.release_policy == expected
    assert terms.refund_policy == terms.release_policy
    assert terms.dispute_policy.enabled is True
    assert terms.dispute_policy.arbiter_required is True
    assert len(terms.terms_hash) == 32


def test_terms_hash_is_deterministic_and_sensitive() -> None:
    first = make_terms(escrow_id=EscrowId(b"\x01" * 32))
    second = make_terms(escrow_id=EscrowId(b"\x01" * 32))
    assert first.terms_hash == second.terms_hash
    changed = make_terms(escrow_id=EscrowId(b"\x01" * 32), amount=2_000_000)
    assert changed.terms_hash != first.terms_hash
    changed_chain = make_terms(chain=FakeChain(name="other"), escrow_id=EscrowId(b"\x01" * 32))
    assert changed_chain.terms_hash != first.terms_hash


def test_duplicate_signer_id_rejected() -> None:
    base = signers()
    duplicate = Signer(SignerId("buyer"), Role.SELLER, FakeKey("seller2"))
    with pytest.raises(TermsError):
        make_terms(signer_set=(base[0], duplicate, base[2]))


def test_duplicate_key_rejected() -> None:
    base = signers()
    duplicate = Signer(SignerId("seller"), Role.SELLER, FakeKey("buyer"))
    with pytest.raises(TermsError):
        make_terms(signer_set=(base[0], duplicate, base[2]))


def test_missing_roles_rejected() -> None:
    base = signers()
    with pytest.raises(TermsError):
        make_terms(signer_set=(base[0], base[2]))
    with pytest.raises(TermsError):
        make_terms(signer_set=(base[1], base[2]))


def test_threshold_rejected() -> None:
    with pytest.raises(TermsError):
        make_terms(threshold=1)
    with pytest.raises(TermsError):
        make_terms(threshold=4)


def test_policy_threshold_and_membership() -> None:
    with pytest.raises(PolicyError):
        make_terms(release_policy=QuorumPolicy(1, (SignerId("buyer"), SignerId("seller"))))
    with pytest.raises(PolicyError):
        make_terms(
            release_policy=QuorumPolicy(
                2, (SignerId("buyer"), SignerId("ghost"))
            )
        )


def test_dispute_requires_arbiter() -> None:
    base = signers()
    no_arbiter = (base[0], base[1])
    terms = make_terms(signer_set=no_arbiter)
    assert terms.dispute_policy.enabled is False


def test_payout_chain_mismatch() -> None:
    chain = FakeChain()
    other = FakeChain(name="other")
    terms = make_terms(chain=chain)
    with pytest.raises(TermsError):
        replace(
            terms,
            buyer_payout=FakePayout(other, "buyer payout"),
        )


def test_deadlines() -> None:
    with pytest.raises(TermsError):
        make_terms(funding_deadline=SETTLEMENT, settlement_deadline=FUNDING)
    with pytest.raises(TermsError):
        make_terms(funding_deadline=NOW, settlement_deadline=SETTLEMENT)
    with pytest.raises(TermsError):
        make_terms(settlement_deadline=NOW + timedelta(days=365 * 6))


def test_evm_salt_generated() -> None:
    terms = make_terms(chain=FakeChain(kind="evm"))
    assert terms.deployment_salt is not None
    assert len(terms.deployment_salt) == 32
    assert terms.chain.kind == "evm"


def test_non_evm_salt_rejected() -> None:
    with pytest.raises(TermsError):
        make_terms(deployment_salt=b"\x01" * 32)


def test_timelock_rules() -> None:
    buyer = SignerId("buyer")
    timelock = FakeTimelock(
        FakeDelay(144),
        buyer,
        RecoveryPolicy(1, (buyer,)),
    )
    terms = make_terms(timelock=timelock)
    assert terms.timelock is timelock
    with pytest.raises(TermsError):
        make_terms(chain=FakeChain(kind="evm"), timelock=timelock)
    bad = FakeTimelock(FakeDelay(144), buyer, RecoveryPolicy(1, (SignerId("seller"),)))
    with pytest.raises(TermsError):
        make_terms(timelock=bad)


def test_metadata_hash_length() -> None:
    with pytest.raises(TermsError):
        make_terms(metadata_hash=b"short")


def test_fee_and_confirmation() -> None:
    with pytest.raises(ValidationError):
        FeePolicy(min_fee=2, max_fee=1)
    with pytest.raises(ValidationError):
        ConfirmationPolicy(0, 1)
    assert ConfirmationPolicy.recommended("bitcoin").settlement_confirmations == 6


def test_validate_creation_time() -> None:
    terms = make_terms()
    with pytest.raises(TermsError):
        terms.validate(SETTLEMENT)
    terms.validate(NOW)


def test_terms_rejects_bad_versions_and_fields() -> None:
    terms = make_terms()
    with pytest.raises(TermsError):
        replace(terms, terms_version="1")  # type: ignore[arg-type]
    with pytest.raises(TermsError):
        replace(terms, overfunding_tolerance=-1)
    with pytest.raises(TermsError):
        replace(terms, metadata_hash=b"\x01")
    with pytest.raises(TermsError):
        replace(terms, deployment_salt=b"\x01")


def test_terms_rejects_bad_asset_and_payout() -> None:
    with pytest.raises(TermsError):
        make_terms(asset=FakeAsset(decimals=999))
    with pytest.raises(TermsError):
        make_terms(asset=FakeAsset(maximum=1), amount=2)
    chain = FakeChain()
    with pytest.raises(TermsError):
        replace(make_terms(), buyer_payout=FakePayout(chain, ""))


def test_terms_rejects_bad_timelock() -> None:
    buyer = SignerId("buyer")
    good = FakeTimelock(FakeDelay(144), buyer, RecoveryPolicy(1, (buyer,)))
    with pytest.raises(TermsError):
        make_terms(timelock=FakeTimelock(FakeDelay(144), "buyer", good.recovery_policy))  # type: ignore[arg-type]
    with pytest.raises(TermsError):
        make_terms(timelock=FakeTimelock(FakeDelay(144), buyer, object()))  # type: ignore[arg-type]
    with pytest.raises(TermsError):
        make_terms(timelock=FakeTimelock(FakeDelay(144), SignerId("seller"), good.recovery_policy))


def test_terms_rejects_bad_fee_and_confirmation() -> None:
    with pytest.raises(ValidationError):
        FeePolicy(1, 2, max_fee_rate_sat_vb=0, min_fee_rate_sat_vb=1)
    with pytest.raises(ValidationError):
        FeePolicy(True, 1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        ConfirmationPolicy.recommended("unknown")


def test_terms_custom_policies() -> None:
    base = signers()
    policy = QuorumPolicy(2, (SignerId("buyer"), SignerId("seller")))
    terms = make_terms(
        release_policy=policy,
        refund_policy=policy,
        signer_set=base,
    )
    assert terms.release_policy == policy
