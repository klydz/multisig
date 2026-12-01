from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from .errors import PolicyError, ValidationError
from .ids import SignerId
from .protocol import SignerKey
from .validation import require_bool, require_int, require_sequence


class Role(StrEnum):
    BUYER = "buyer"
    SELLER = "seller"
    ARBITER = "arbiter"


@dataclass(frozen=True, slots=True)
class Signer:
    signer_id: SignerId
    role: Role
    key: SignerKey

    def __post_init__(self) -> None:
        if not isinstance(self.signer_id, SignerId):
            raise ValidationError("signer id")
        if not isinstance(self.role, Role):
            raise ValidationError("signer role")
        if not callable(getattr(self.key, "to_canonical", None)):
            raise ValidationError("signer key")

    def to_canonical(self) -> dict[str, object]:
        return {
            "signer_id": self.signer_id.value,
            "role": self.role.value,
            "key": self.key.to_canonical(),
        }


def _allowed(value: object) -> tuple[SignerId, ...]:
    try:
        items = require_sequence(value, "allowed", 1, 15)
    except ValidationError as exc:
        raise PolicyError("allowed") from exc
    out: list[SignerId] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, SignerId):
            raise PolicyError("allowed signer")
        if item.value in seen:
            raise PolicyError("allowed duplicate")
        seen.add(item.value)
        out.append(item)
    return tuple(out)


def _validate_membership(
    allowed: tuple[SignerId, ...],
    signers: tuple[Signer, ...],
) -> None:
    signer_ids = {signer.signer_id.value for signer in signers}
    for signer_id in allowed:
        if signer_id.value not in signer_ids:
            raise PolicyError("allowed unknown")


@dataclass(frozen=True, slots=True)
class QuorumPolicy:
    threshold: int
    allowed: tuple[SignerId, ...]

    def __post_init__(self) -> None:
        try:
            threshold = require_int(self.threshold, "threshold", 2, 15)
        except ValidationError as exc:
            raise PolicyError("threshold") from exc
        allowed = _allowed(self.allowed)
        if threshold > len(allowed):
            raise PolicyError("policy size")
        object.__setattr__(self, "threshold", threshold)
        object.__setattr__(self, "allowed", allowed)

    def validate_for(self, signers: tuple[Signer, ...], minimum: int) -> None:
        _validate_membership(self.allowed, signers)
        limit = require_int(minimum, "minimum", 1, 15)
        if self.threshold < limit:
            raise PolicyError("policy threshold")

    def to_canonical(self) -> dict[str, object]:
        return {
            "threshold": self.threshold,
            "allowed": [signer_id.value for signer_id in self.allowed],
        }


@dataclass(frozen=True, slots=True)
class RecoveryPolicy:
    threshold: int
    allowed: tuple[SignerId, ...]

    def __post_init__(self) -> None:
        try:
            threshold = require_int(self.threshold, "threshold", 1, 15)
        except ValidationError as exc:
            raise PolicyError("threshold") from exc
        allowed = _allowed(self.allowed)
        if threshold > len(allowed):
            raise PolicyError("policy size")
        object.__setattr__(self, "threshold", threshold)
        object.__setattr__(self, "allowed", allowed)

    def validate_for(self, signers: tuple[Signer, ...]) -> None:
        _validate_membership(self.allowed, signers)

    def to_canonical(self) -> dict[str, object]:
        return {
            "threshold": self.threshold,
            "allowed": [signer_id.value for signer_id in self.allowed],
        }


@dataclass(frozen=True, slots=True)
class DisputePolicy:
    enabled: bool
    arbiter_required: bool
    arbiter_ids: tuple[SignerId, ...]
    allowed_openers: tuple[Role, ...] = (Role.BUYER, Role.SELLER)

    def __post_init__(self) -> None:
        try:
            enabled = require_bool(self.enabled, "dispute enabled")
            required = require_bool(self.arbiter_required, "arbiter required")
        except ValidationError as exc:
            raise PolicyError("dispute policy") from exc
        arbiter_ids = _optional_ids(self.arbiter_ids)
        try:
            openers = require_sequence(self.allowed_openers, "openers", 1, 3)
        except ValidationError as exc:
            raise PolicyError("openers") from exc
        roles: list[Role] = []
        seen: set[str] = set()
        for role in openers:
            if not isinstance(role, Role):
                raise PolicyError("opener role")
            if role.value in seen:
                raise PolicyError("opener duplicate")
            seen.add(role.value)
            roles.append(role)
        if required and not enabled:
            raise PolicyError("arbiter disabled")
        if enabled and not arbiter_ids:
            raise PolicyError("arbiter required")
        object.__setattr__(self, "enabled", enabled)
        object.__setattr__(self, "arbiter_required", required)
        object.__setattr__(self, "arbiter_ids", arbiter_ids)
        object.__setattr__(self, "allowed_openers", tuple(roles))

    def validate_for(self, signers: tuple[Signer, ...]) -> None:
        by_id = {signer.signer_id.value: signer for signer in signers}
        for signer_id in self.arbiter_ids:
            signer = by_id.get(signer_id.value)
            if signer is None or signer.role is not Role.ARBITER:
                raise PolicyError("arbiter signer")

    def to_canonical(self) -> dict[str, object]:
        return {
            "enabled": self.enabled,
            "arbiter_required": self.arbiter_required,
            "arbiter_ids": [signer_id.value for signer_id in self.arbiter_ids],
            "allowed_openers": [role.value for role in self.allowed_openers],
        }


def _optional_ids(value: object) -> tuple[SignerId, ...]:
    try:
        items = require_sequence(value, "arbiters", 0, 15)
    except ValidationError as exc:
        raise PolicyError("arbiters") from exc
    out: list[SignerId] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, SignerId):
            raise PolicyError("arbiter id")
        if item.value in seen:
            raise PolicyError("arbiter duplicate")
        seen.add(item.value)
        out.append(item)
    return tuple(out)


class TimelockPolicy(Protocol):
    delay: object
    refund_signer_id: SignerId
    recovery_policy: RecoveryPolicy

    def to_canonical(self) -> object: ...


__all__ = [
    "DisputePolicy",
    "QuorumPolicy",
    "RecoveryPolicy",
    "Role",
    "Signer",
    "TimelockPolicy",
]
