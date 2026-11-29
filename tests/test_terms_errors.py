from __future__ import annotations

from dataclasses import dataclass, replace

import pytest

from multisig_escrow.core import (
    EscrowId,
    SignerId,
    TermsError,
    ValidationError,
)
from tests.fakes import FUNDING, NOW, FakeChain, FakePayout, make_terms, signers


@dataclass(frozen=True)
class BadCanonicalChain:
    kind: str = "bitcoin"

    def to_canonical(self) -> object:
        raise RuntimeError("canonical")


@dataclass(frozen=True)
class NoCanonicalChain:
    kind: str = "bitcoin"


@dataclass(frozen=True)
class BadCanonicalAsset:
    symbol: str = "BTC"
    decimals: int = 8

    def validate_amount(self, amount: int) -> None:
        return None

    def to_canonical(self) -> object:
        raise RuntimeError("canonical")


@dataclass(frozen=True)
class BadPayout:
    chain: object
    address: str = "x"

    def validate(self) -> None:
        raise RuntimeError("validate")

    def display(self) -> str:
        return self.address

    def to_canonical(self) -> object:
        return {"address": self.address}


def test_bad_canonical_chain() -> None:
    with pytest.raises(TermsError):
        make_terms(chain=BadCanonicalChain())  # type: ignore[arg-type]


def test_missing_chain_attribute() -> None:
    with pytest.raises(TermsError):
        make_terms(chain=NoCanonicalChain())  # type: ignore[arg-type]


def test_bad_asset_canonical() -> None:
    with pytest.raises(TermsError):
        make_terms(asset=BadCanonicalAsset())  # type: ignore[arg-type]


def test_bad_payout_validate() -> None:
    terms = make_terms()
    with pytest.raises(TermsError):
        replace(terms, buyer_payout=BadPayout(FakeChain()))  # type: ignore[arg-type]


def test_terms_bad_field_types() -> None:
    terms = make_terms()
    for change in (
        {"escrow_id": object()},
        {"signers": (object(),)},
        {"dispute_policy": object()},
        {"release_policy": object()},
        {"refund_policy": object()},
        {"confirmation_policy": object()},
        {"fee_policy": object()},
    ):
        with pytest.raises((TermsError, ValidationError)):
            replace(terms, **change)


def test_terms_seller_chain_and_salt() -> None:
    terms = make_terms()
    other = FakePayout(FakeChain(name="other"), "seller")
    with pytest.raises(TermsError):
        replace(terms, seller_payout=other)
    with pytest.raises(TermsError):
        replace(terms, chain=FakeChain(kind="evm"), deployment_salt=None)
    with pytest.raises(TermsError):
        replace(terms, chain=FakeChain(kind="bitcoin"), deployment_salt=b"\x00" * 32)


def test_terms_validate_past() -> None:
    terms = make_terms()
    with pytest.raises(TermsError):
        terms.validate(FUNDING)
    with pytest.raises(TermsError):
        terms.validate(NOW + (FUNDING - NOW) * 2)


def test_terms_out_of_range_threshold() -> None:
    terms = make_terms()
    with pytest.raises(TermsError):
        replace(terms, threshold=4)
    with pytest.raises(TermsError):
        replace(terms, escrow_id=EscrowId(b"\x01" * 32), threshold=1)
    with pytest.raises(TermsError):
        replace(
            terms,
            release_policy=object(),
            signers=signers(),
            escrow_id=SignerId("buyer"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class NonCallableChain:
    kind: str = "bitcoin"
    to_canonical = 1


@dataclass(frozen=True)
class ValidationCanonicalChain:
    kind: str = "bitcoin"

    def to_canonical(self) -> object:
        raise ValidationError("canonical")


def test_non_callable_and_validation_canonical() -> None:
    with pytest.raises(TermsError):
        make_terms(chain=NonCallableChain())  # type: ignore[arg-type]
    with pytest.raises(TermsError):
        make_terms(chain=ValidationCanonicalChain())  # type: ignore[arg-type]


def test_non_signer_entries() -> None:
    with pytest.raises(TermsError):
        make_terms(signer_set=(object(), object()))  # type: ignore[arg-type]


def test_missing_arbiter_role() -> None:
    from multisig_escrow.core import DisputePolicy

    terms = make_terms(signer_set=signers()[:2])
    with pytest.raises(TermsError):
        replace(
            terms,
            dispute_policy=DisputePolicy(True, True, (SignerId("buyer"),)),
        )


def test_evm_salt_missing() -> None:
    terms = make_terms(chain=FakeChain(kind="evm"))
    with pytest.raises(TermsError):
        replace(terms, deployment_salt=None)
