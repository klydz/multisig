from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from multisig_escrow.core import (
    MAX_BTC_SATS,
    ChainFamily,
    ConfirmationPolicy,
    DisputePolicy,
    EscrowId,
    EscrowTerms,
    FeePolicy,
    QuorumPolicy,
    RecoveryPolicy,
    Role,
    Signer,
    SignerId,
    ValidationError,
)

NOW = datetime(2026, 1, 1, tzinfo=UTC)
FUNDING = NOW + timedelta(days=1)
SETTLEMENT = NOW + timedelta(days=30)


@dataclass(frozen=True)
class FakeChain:
    kind: str = "bitcoin"
    name: str = "main"

    @property
    def family(self) -> ChainFamily:
        return ChainFamily.BITCOIN if self.kind == "bitcoin" else ChainFamily.EVM

    def to_canonical(self) -> dict[str, object]:
        return {"kind": self.kind, "name": self.name}


@dataclass(frozen=True)
class FakeAsset:
    symbol: str = "BTC"
    decimals: int = 8
    maximum: int = MAX_BTC_SATS

    def validate_amount(self, amount: int) -> None:
        if amount > self.maximum:
            raise ValidationError("amount high")

    def to_canonical(self) -> dict[str, object]:
        return {
            "symbol": self.symbol,
            "decimals": self.decimals,
            "maximum": self.maximum,
        }


@dataclass(frozen=True)
class FakeKey:
    name: str

    def to_canonical(self) -> dict[str, object]:
        return {"name": self.name}


@dataclass(frozen=True)
class FakePayout:
    chain: FakeChain
    address: str

    def validate(self) -> None:
        if not self.address:
            raise ValidationError("address")

    def display(self) -> str:
        return self.address

    def to_canonical(self) -> dict[str, object]:
        return {"chain": self.chain.to_canonical(), "address": self.address}


@dataclass(frozen=True)
class FakeDelay:
    blocks: int

    def to_canonical(self) -> dict[str, object]:
        return {"blocks": self.blocks}


@dataclass(frozen=True)
class FakeTimelock:
    delay: FakeDelay
    refund_signer_id: SignerId
    recovery_policy: RecoveryPolicy

    def to_canonical(self) -> dict[str, object]:
        return {
            "delay": self.delay.to_canonical(),
            "refund_signer_id": self.refund_signer_id.value,
            "recovery_policy": self.recovery_policy.to_canonical(),
        }


def signers() -> tuple[Signer, Signer, Signer]:
    return (
        Signer(SignerId("buyer"), Role.BUYER, FakeKey("buyer")),
        Signer(SignerId("seller"), Role.SELLER, FakeKey("seller")),
        Signer(SignerId("arbiter"), Role.ARBITER, FakeKey("arbiter")),
    )


def make_terms(
    *,
    chain: FakeChain | None = None,
    asset: FakeAsset | None = None,
    signer_set: tuple[Signer, ...] | None = None,
    threshold: int = 2,
    amount: int = 1_000_000,
    funding_deadline: datetime = FUNDING,
    settlement_deadline: datetime = SETTLEMENT,
    release_policy: QuorumPolicy | None = None,
    refund_policy: QuorumPolicy | None = None,
    dispute_policy: DisputePolicy | None = None,
    timelock: FakeTimelock | None = None,
    metadata_hash: bytes | None = None,
    deployment_salt: bytes | None = None,
    overfunding_tolerance: int = 0,
    escrow_id: EscrowId | None = None,
) -> EscrowTerms:
    chain = chain or FakeChain()
    asset = asset or FakeAsset()
    if signer_set is None:
        signer_set = signers()
    return EscrowTerms.create(
        escrow_id=escrow_id or EscrowId.generate(),
        chain=chain,
        asset=asset,
        amount=amount,
        signers=signer_set,
        threshold=threshold,
        buyer_payout=FakePayout(chain, "buyer payout"),
        seller_payout=FakePayout(chain, "seller payout"),
        funding_deadline=funding_deadline,
        settlement_deadline=settlement_deadline,
        confirmation_policy=ConfirmationPolicy.recommended(chain.kind),
        fee_policy=FeePolicy(min_fee=1000, max_fee=20000),
        release_policy=release_policy,
        refund_policy=refund_policy,
        dispute_policy=dispute_policy,
        timelock=timelock,
        metadata_hash=metadata_hash,
        deployment_salt=deployment_salt,
        overfunding_tolerance=overfunding_tolerance,
        now=NOW,
    )
