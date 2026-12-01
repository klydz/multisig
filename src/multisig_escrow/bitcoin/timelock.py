from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ..core.errors import PolicyError, TimelockError, ValidationError
from ..core.ids import SignerId
from ..core.roles import RecoveryPolicy
from ..core.validation import require_bytes, require_int

_BLOCKS_MAX = 0xFFFF
_CONFIRMATIONS_MAX = (1 << 32) - 1
_PUSH_MAX = 0xFFFF


class CsvUnit(StrEnum):
    BLOCKS = "blocks"


@dataclass(frozen=True, slots=True)
class CsvDelay:
    value: int
    unit: CsvUnit = CsvUnit.BLOCKS

    def __post_init__(self) -> None:
        value = require_int(self.value, "delay", 1, _BLOCKS_MAX)
        if not isinstance(self.unit, CsvUnit) or self.unit is not CsvUnit.BLOCKS:
            raise ValidationError("delay unit")
        object.__setattr__(self, "value", value)

    @classmethod
    def blocks(cls, value: int) -> CsvDelay:
        return cls(value, CsvUnit.BLOCKS)

    def sequence(self) -> int:
        return self.value

    def to_canonical(self) -> dict[str, object]:
        return {"value": self.value, "unit": self.unit.value}


@dataclass(frozen=True, slots=True)
class TimelockMaturity:
    confirmations: int

    def __post_init__(self) -> None:
        require_int(self.confirmations, "maturity", 0, _CONFIRMATIONS_MAX)

    def to_canonical(self) -> dict[str, object]:
        return {"confirmations": self.confirmations}


@dataclass(frozen=True, slots=True)
class TimelockRefund:
    delay: CsvDelay
    refund_signer_id: SignerId
    refund_policy: RecoveryPolicy

    def __post_init__(self) -> None:
        if not isinstance(self.delay, CsvDelay):
            raise ValidationError("delay")
        if not isinstance(self.refund_signer_id, SignerId):
            raise ValidationError("refund signer")
        if not isinstance(self.refund_policy, RecoveryPolicy):
            raise ValidationError("refund policy")
        if self.refund_policy.threshold != 1:
            raise PolicyError("refund threshold")
        if self.refund_policy.allowed != (self.refund_signer_id,):
            raise PolicyError("refund allowed")

    @property
    def recovery_policy(self) -> RecoveryPolicy:
        return self.refund_policy

    def sequence(self) -> int:
        return self.delay.sequence()

    def to_canonical(self) -> dict[str, object]:
        return {
            "delay": self.delay.to_canonical(),
            "refund_signer_id": self.refund_signer_id.value,
            "refund_policy": self.refund_policy.to_canonical(),
        }


def validate_maturity(
    timelock: TimelockRefund,
    maturity: TimelockMaturity,
    funding_confirmations: tuple[int, ...] = (),
) -> TimelockMaturity:
    if not isinstance(timelock, TimelockRefund):
        raise TimelockError("timelock")
    if not isinstance(maturity, TimelockMaturity):
        raise TimelockError("maturity")
    required = timelock.delay.value
    if maturity.confirmations < required:
        raise TimelockError("immature")
    for confirmations in funding_confirmations:
        if not isinstance(confirmations, int) or isinstance(confirmations, bool):
            raise TimelockError("confirmations")
        if confirmations < required:
            raise TimelockError("immature")
    return maturity


def _push_int(value: int) -> bytes:
    number = require_int(value, "script number", 0, _PUSH_MAX)
    if number == 0:
        return b"\x00"
    if number <= 16:
        return bytes([0x50 + number])
    raw = number.to_bytes((number.bit_length() + 7) // 8, "little")
    if raw[-1] & 0x80:
        raw += b"\x00"
    return bytes([len(raw)]) + raw


def _push_bytes(value: bytes) -> bytes:
    raw = require_bytes(value, "push", minimum=1, maximum=75)
    return bytes([len(raw)]) + raw


def _multisig(threshold: int, keys: tuple[bytes, ...]) -> bytes:
    raw = bytes([0x50 + threshold])
    raw += b"".join(_push_bytes(key) for key in keys)
    raw += bytes([0x50 + len(keys), 0xAE])
    return raw


def build_timelock_script(
    threshold: int,
    public_keys: tuple[bytes, ...],
    sequence: int,
    refund_public_key: bytes,
) -> bytes:
    count = require_int(threshold, "threshold", 2, 15)
    try:
        keys = tuple(sorted(public_keys))
    except TypeError as exc:
        raise ValidationError("keys") from exc
    if len(keys) < count or len(keys) > 15 or len(set(keys)) != len(keys):
        raise ValidationError("keys")
    for key in keys:
        if not isinstance(key, bytes) or len(key) != 33 or key[0] not in (2, 3):
            raise ValidationError("public key")
    if (
        not isinstance(refund_public_key, bytes)
        or len(refund_public_key) != 33
        or refund_public_key[0] not in (2, 3)
    ):
        raise ValidationError("refund key")
    value = require_int(sequence, "sequence", 1, _BLOCKS_MAX)
    raw = b"\x63" + _multisig(count, keys)
    raw += b"\x67" + _push_int(value) + b"\xb2\x75"
    raw += _push_bytes(refund_public_key) + b"\xac\x68"
    return raw


__all__ = [
    "CsvDelay",
    "CsvUnit",
    "TimelockMaturity",
    "TimelockRefund",
    "build_timelock_script",
    "validate_maturity",
]
