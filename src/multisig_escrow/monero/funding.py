from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from ..core.capabilities import ChainTip, EvidenceContext
from ..core.codec import canonical_hash
from ..core.errors import ValidationError
from ..core.validation import require_bytes, require_hash, require_int, require_sequence
from .addresses import MoneroAddress


class MoneroFundingMode(StrEnum):
    ATTESTED_SCAN = "attested_scan"
    TRANSACTION_PROOF = "transaction_proof"
    EXTERNAL_VERIFIER = "external_verifier"


class MoneroFundingVerifier(Protocol):
    def verify(
        self,
        terms: object,
        evidence: MoneroFundingEvidence,
        context: EvidenceContext,
    ) -> None: ...


@dataclass(frozen=True, slots=True)
class MoneroFundingTarget:
    address: MoneroAddress
    amount: int
    confirmations: int
    tolerance: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.address, MoneroAddress):
            raise ValidationError("funding address")
        object.__setattr__(
            self,
            "amount",
            require_int(self.amount, "funding amount", 1, (1 << 64) - 1),
        )
        object.__setattr__(
            self,
            "confirmations",
            require_int(self.confirmations, "funding confirmations", 0, (1 << 32) - 1),
        )
        object.__setattr__(
            self,
            "tolerance",
            require_int(self.tolerance, "funding tolerance", 0, (1 << 64) - 1),
        )

    def to_canonical(self) -> dict[str, object]:
        return {
            "address": self.address.to_canonical(),
            "amount": self.amount,
            "confirmations": self.confirmations,
            "tolerance": self.tolerance,
        }


@dataclass(frozen=True, slots=True)
class MoneroFundingEvidence:
    txid: bytes
    output_index: int
    output_key: bytes
    commitment: bytes
    amount: int
    confirmations: int
    block_height: int | None
    proof: bytes | None = None
    attestation: bytes | None = None
    mode: MoneroFundingMode = MoneroFundingMode.ATTESTED_SCAN

    def __post_init__(self) -> None:
        object.__setattr__(self, "txid", require_hash(self.txid, "txid"))
        object.__setattr__(
            self,
            "output_index",
            require_int(self.output_index, "output index", 0, (1 << 32) - 1),
        )
        object.__setattr__(
            self,
            "output_key",
            require_bytes(self.output_key, "output key", 32),
        )
        object.__setattr__(
            self,
            "commitment",
            require_bytes(self.commitment, "commitment", 32),
        )
        object.__setattr__(
            self,
            "amount",
            require_int(self.amount, "funding amount", 1, (1 << 64) - 1),
        )
        object.__setattr__(
            self,
            "confirmations",
            require_int(self.confirmations, "funding confirmations", 0, (1 << 32) - 1),
        )
        if self.block_height is not None:
            object.__setattr__(
                self,
                "block_height",
                require_int(self.block_height, "block height", 0, (1 << 64) - 1),
            )
        proof = self.proof
        attestation = self.attestation
        if proof is not None:
            proof = require_bytes(proof, "funding proof", minimum=1, maximum=4096)
        if attestation is not None:
            attestation = require_bytes(
                attestation,
                "funding attestation",
                minimum=1,
                maximum=4096,
            )
        if not isinstance(self.mode, MoneroFundingMode):
            raise ValidationError("funding mode")
        if self.mode is MoneroFundingMode.TRANSACTION_PROOF:
            if proof is None:
                raise ValidationError("funding proof")
            if attestation is not None:
                raise ValidationError("funding attestation")
        else:
            if attestation is None:
                raise ValidationError("funding attestation")
            if proof is not None:
                raise ValidationError("funding proof")
        object.__setattr__(self, "proof", proof)
        object.__setattr__(self, "attestation", attestation)

    @property
    def evidence_hash(self) -> bytes:
        return canonical_hash(self.to_canonical())

    def to_canonical(self) -> dict[str, object]:
        return {
            "txid": self.txid.hex(),
            "output_index": self.output_index,
            "output_key": self.output_key.hex(),
            "commitment": self.commitment.hex(),
            "amount": self.amount,
            "confirmations": self.confirmations,
            "block_height": self.block_height,
            "proof": None if self.proof is None else self.proof.hex(),
            "attestation": None if self.attestation is None else self.attestation.hex(),
            "mode": self.mode.value,
        }


@dataclass(frozen=True, slots=True)
class MoneroRingContext:
    tip: ChainTip
    ring_members: tuple[tuple[bytes, ...], ...]
    output_commitments: tuple[bytes, ...]
    unlock_height: int | None = None
    ring_commitments: tuple[tuple[bytes, ...], ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.tip, ChainTip):
            raise ValidationError("ring tip")
        raw_rings = require_sequence(self.ring_members, "ring members", 1, 16)
        rings: list[tuple[bytes, ...]] = []
        for item in raw_rings:
            keys = require_sequence(item, "ring", 16, 16)
            ring = tuple(require_hash(key, "ring key") for key in keys)
            if len(set(ring)) != 16:
                raise ValidationError("ring duplicate")
            rings.append(ring)
        commitments = require_sequence(self.output_commitments, "commitments", 0, 16)
        objects = tuple(require_hash(item, "commitment") for item in commitments)
        raw_ring_commitments = require_sequence(
            self.ring_commitments,
            "ring commitments",
            0,
            16,
        )
        ring_commitments: list[tuple[bytes, ...]] = []
        for item in raw_ring_commitments:
            values = require_sequence(item, "ring commitment", 16, 16)
            ring_commitments.append(
                tuple(require_hash(value, "ring commitment") for value in values)
            )
        if ring_commitments and len(ring_commitments) != len(rings):
            raise ValidationError("ring commitment shape")
        if self.unlock_height is not None:
            object.__setattr__(
                self,
                "unlock_height",
                require_int(self.unlock_height, "unlock height", 0, (1 << 64) - 1),
            )
        object.__setattr__(self, "ring_members", tuple(rings))
        object.__setattr__(self, "output_commitments", objects)
        object.__setattr__(self, "ring_commitments", tuple(ring_commitments))

    @property
    def context_hash(self) -> bytes:
        return canonical_hash(self.to_canonical())

    def to_canonical(self) -> dict[str, object]:
        return {
            "tip": self.tip.to_canonical(),
            "ring_members": [[key.hex() for key in ring] for ring in self.ring_members],
            "output_commitments": [item.hex() for item in self.output_commitments],
            "unlock_height": self.unlock_height,
            "ring_commitments": [
                [item.hex() for item in ring] for ring in self.ring_commitments
            ],
        }


__all__ = [
    "MoneroFundingEvidence",
    "MoneroFundingMode",
    "MoneroFundingTarget",
    "MoneroFundingVerifier",
    "MoneroRingContext",
]
