from __future__ import annotations

import pytest

from multisig_escrow.core import (
    DisputePolicy,
    PolicyError,
    QuorumPolicy,
    RecoveryPolicy,
    Role,
    SignerId,
)
from tests.fakes import signers


def test_quorum_policy() -> None:
    policy = QuorumPolicy(2, (SignerId("buyer"), SignerId("seller")))
    policy.validate_for(signers(), 2)
    assert policy.to_canonical() == {"threshold": 2, "allowed": ["buyer", "seller"]}


def test_quorum_policy_rejects_unknown_and_low() -> None:
    with pytest.raises(PolicyError):
        QuorumPolicy(2, (SignerId("buyer"), SignerId("ghost"))).validate_for(signers(), 2)
    with pytest.raises(PolicyError):
        QuorumPolicy(2, (SignerId("buyer"), SignerId("seller"))).validate_for(signers(), 3)
    with pytest.raises(PolicyError):
        QuorumPolicy(3, (SignerId("buyer"), SignerId("seller")))


def test_recovery_policy_allows_one() -> None:
    policy = RecoveryPolicy(1, (SignerId("buyer"),))
    policy.validate_for(signers())
    assert policy.threshold == 1


def test_dispute_policy() -> None:
    policy = DisputePolicy(True, True, (SignerId("arbiter"),))
    policy.validate_for(signers())
    assert policy.allowed_openers == (Role.BUYER, Role.SELLER)
    with pytest.raises(PolicyError):
        DisputePolicy(False, True, ())
    with pytest.raises(PolicyError):
        DisputePolicy(True, True, ()).validate_for(signers())


def test_signer_validation() -> None:
    from multisig_escrow.core import Signer, ValidationError
    from tests.fakes import FakeKey

    with pytest.raises(ValidationError):
        Signer("buyer", Role.BUYER, FakeKey("buyer"))  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Signer(SignerId("buyer"), "buyer", FakeKey("buyer"))  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Signer(SignerId("buyer"), Role.BUYER, object())  # type: ignore[arg-type]


def test_policy_validation() -> None:

    with pytest.raises(PolicyError):
        QuorumPolicy(1, ())
    with pytest.raises(PolicyError):
        QuorumPolicy(2, (SignerId("buyer"), SignerId("buyer")))
    with pytest.raises(PolicyError):
        QuorumPolicy(1, ("buyer",))  # type: ignore[arg-type]
    with pytest.raises(PolicyError):
        RecoveryPolicy(2, (SignerId("buyer"),))
    with pytest.raises(PolicyError):
        RecoveryPolicy(1, (SignerId("buyer"), SignerId("buyer")))


def test_dispute_validation() -> None:
    from multisig_escrow.core import Signer, ValidationError
    from tests.fakes import FakeKey

    with pytest.raises(PolicyError):
        DisputePolicy(True, True, ())
    with pytest.raises(PolicyError):
        DisputePolicy(False, True, ())
    with pytest.raises(ValidationError):
        DisputePolicy(True, False, (), ())  # type: ignore[arg-type]
    with pytest.raises(PolicyError):
        DisputePolicy(True, False, (), (Role.BUYER, Role.BUYER))
    with pytest.raises(PolicyError):
        DisputePolicy(True, False, (), ("buyer",))  # type: ignore[arg-type]
    wrong = (Signer(SignerId("buyer"), Role.BUYER, FakeKey("buyer")),)
    with pytest.raises(PolicyError):
        DisputePolicy(True, True, (SignerId("buyer"),)).validate_for(wrong)


def test_dispute_arbiter_id_validation() -> None:
    with pytest.raises(PolicyError):
        DisputePolicy(True, False, object())  # type: ignore[arg-type]
    with pytest.raises(PolicyError):
        DisputePolicy(True, False, ("buyer",))  # type: ignore[arg-type]
    with pytest.raises(PolicyError):
        DisputePolicy(True, False, (SignerId("buyer"), SignerId("buyer")))
