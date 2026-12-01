from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

from ..core.amounts import MAX_BTC_SATS
from ..core.errors import SettlementError, ValidationError
from ..core.terms import FeePolicy
from ..core.validation import require_bytes, require_int
from ..fsm.states import SettlementPath

if TYPE_CHECKING:
    from .policy import BitcoinPolicy

_DUST_RELAY_RATE = 3
_WITNESS_SPEND_SIZE = 67
_LEGACY_SPEND_SIZE = 148
_MIN_SIGNATURE_SIZE = 69
_MAX_SIGNATURE_SIZE = 73


class BitcoinFeePolicy(FeePolicy):
    __slots__ = ()

    def __init__(
        self,
        min_fee: int | None = None,
        max_fee: int | None = None,
        max_fee_rate_sat_vb: int | None = None,
        min_fee_rate_sat_vb: int = 1,
        *,
        min_fee_sats: int | None = None,
        max_fee_sats: int | None = None,
    ) -> None:
        if min_fee is not None and min_fee_sats is not None and min_fee != min_fee_sats:
            raise ValidationError("min fee alias")
        if max_fee is not None and max_fee_sats is not None and max_fee != max_fee_sats:
            raise ValidationError("max fee alias")
        minimum = min_fee if min_fee is not None else min_fee_sats
        maximum = max_fee if max_fee is not None else max_fee_sats
        if minimum is None or maximum is None:
            raise ValidationError("fee missing")
        FeePolicy.__init__(
            self,
            min_fee=minimum,
            max_fee=maximum,
            max_fee_rate_sat_vb=max_fee_rate_sat_vb,
            min_fee_rate_sat_vb=min_fee_rate_sat_vb,
        )

    def __post_init__(self) -> None:
        FeePolicy.__post_init__(self)
        if self.min_fee > MAX_BTC_SATS or self.max_fee > MAX_BTC_SATS:
            raise ValidationError("fee high")

    @property
    def min_fee_sats(self) -> int:
        return self.min_fee

    @property
    def max_fee_sats(self) -> int:
        return self.max_fee

    @classmethod
    def from_sats(
        cls,
        min_fee_sats: int,
        max_fee_sats: int,
        max_fee_rate_sat_vb: int | None = None,
        min_fee_rate_sat_vb: int = 1,
    ) -> BitcoinFeePolicy:
        return cls(
            min_fee_sats=min_fee_sats,
            max_fee_sats=max_fee_sats,
            max_fee_rate_sat_vb=max_fee_rate_sat_vb,
            min_fee_rate_sat_vb=min_fee_rate_sat_vb,
        )


@dataclass(frozen=True, slots=True)
class VsizeEstimate:
    minimum: int
    maximum: int

    def __post_init__(self) -> None:
        minimum = require_int(self.minimum, "vsize", 1, (1 << 63) - 1)
        maximum = require_int(self.maximum, "vsize", 1, (1 << 63) - 1)
        if minimum > maximum:
            raise ValidationError("vsize order")
        object.__setattr__(self, "minimum", minimum)
        object.__setattr__(self, "maximum", maximum)


@dataclass(frozen=True, slots=True)
class FeeBounds:
    minimum: int
    maximum: int

    def __post_init__(self) -> None:
        minimum = require_int(self.minimum, "min fee", 0, MAX_BTC_SATS)
        maximum = require_int(self.maximum, "max fee", 0, MAX_BTC_SATS)
        if minimum > maximum:
            raise ValidationError("fee order")
        object.__setattr__(self, "minimum", minimum)
        object.__setattr__(self, "maximum", maximum)


def _varint_size(value: int) -> int:
    if value < 0xFD:
        return 1
    if value <= 0xFFFF:
        return 3
    if value <= 0xFFFFFFFF:
        return 5
    return 9


def _push_size(length: int) -> int:
    if length < 0x4C:
        return 1 + length
    if length <= 0xFF:
        return 2 + length
    if length <= 0xFFFF:
        return 3 + length
    return 5 + length


def _witness_program(script_pubkey: bytes) -> bool:
    if len(script_pubkey) < 4 or len(script_pubkey) > 42:
        return False
    version = script_pubkey[0]
    if version != 0 and not 0x51 <= version <= 0x60:
        return False
    length = script_pubkey[1]
    return 2 <= length <= 40 and length + 2 == len(script_pubkey)


def dust_threshold(script_pubkey: bytes, fee_rate_sat_vb: int = _DUST_RELAY_RATE) -> int:
    script = require_bytes(script_pubkey, "script pubkey", minimum=1, maximum=10000)
    rate = require_int(fee_rate_sat_vb, "dust rate", 0, MAX_BTC_SATS)
    if script[0] == 0x6A:
        return 0
    output_size = 8 + _varint_size(len(script)) + len(script)
    spend_size = _WITNESS_SPEND_SIZE if _witness_program(script) else _LEGACY_SPEND_SIZE
    return (output_size + spend_size) * max(rate, _DUST_RELAY_RATE)


def is_dust(amount: int, script_pubkey: bytes, fee_rate_sat_vb: int = _DUST_RELAY_RATE) -> bool:
    value = require_int(amount, "dust amount", 0, MAX_BTC_SATS)
    return value < dust_threshold(script_pubkey, fee_rate_sat_vb)


def vsize_bounds(
    policy: BitcoinPolicy,
    input_count: int,
    output_scripts: Sequence[bytes] | int,
    path: SettlementPath = SettlementPath.PRIMARY,
) -> VsizeEstimate:
    from .policy import BitcoinPolicy as Policy

    if not isinstance(policy, Policy):
        raise ValidationError("policy")
    if not isinstance(path, SettlementPath):
        raise ValidationError("path")
    count = require_int(input_count, "input count", 1, 100)
    if isinstance(output_scripts, int) and not isinstance(output_scripts, bool):
        outputs = require_int(output_scripts, "output count", 1, 100)
        scripts = (b"\x00\x20" + b"\x00" * 32,) * outputs
    else:
        try:
            scripts = tuple(cast(Any, output_scripts))
        except TypeError as exc:
            raise ValidationError("output scripts") from exc
    if not 1 <= len(scripts) <= 100:
        raise ValidationError("output count")
    for script in scripts:
        require_bytes(script, "output script", minimum=1, maximum=10000)
    if path is SettlementPath.TIMELOCK:
        if policy.timelock is None:
            raise ValidationError("timelock missing")
        signatures = 1
    else:
        signatures = policy.threshold
    witness_script = policy.witness_script()
    redeem_script = policy.redeem_script()
    script_sig = 0 if redeem_script is None else _push_size(len(redeem_script))
    input_base = 36 + _varint_size(script_sig) + script_sig + 4
    output_base = sum(8 + _varint_size(len(script)) + len(script) for script in scripts)
    base = 4 + _varint_size(count) + _varint_size(len(scripts))
    base += count * input_base + output_base + 4

    def witness(signature_size: int) -> int:
        stack = 1
        if path is SettlementPath.TIMELOCK:
            stack += 1 + signature_size
            stack += 1
        else:
            stack += 1
            stack += signatures * (1 + signature_size)
            if policy.timelock is not None:
                stack += 2
        stack += _varint_size(len(witness_script)) + len(witness_script)
        return 2 + count * stack

    def vsize(signature_size: int) -> int:
        return base + (witness(signature_size) + 3) // 4

    return VsizeEstimate(vsize(_MIN_SIGNATURE_SIZE), vsize(_MAX_SIGNATURE_SIZE))


def estimate_vsize(
    policy: BitcoinPolicy,
    input_count: int,
    output_scripts: Sequence[bytes] | int,
    path: SettlementPath = SettlementPath.PRIMARY,
) -> int:
    return vsize_bounds(policy, input_count, output_scripts, path).maximum


def fee_bounds(policy: FeePolicy, estimate: VsizeEstimate | int) -> FeeBounds:
    if not isinstance(policy, FeePolicy):
        raise ValidationError("fee policy")
    if isinstance(estimate, int) and not isinstance(estimate, bool):
        estimate = VsizeEstimate(estimate, estimate)
    if not isinstance(estimate, VsizeEstimate):
        raise ValidationError("vsize")
    minimum = max(
        policy.min_fee,
        policy.min_fee_rate_sat_vb * estimate.maximum,
    )
    maximum = policy.max_fee
    if policy.max_fee_rate_sat_vb is not None:
        maximum = min(
            maximum,
            policy.max_fee_rate_sat_vb * estimate.minimum,
        )
    return FeeBounds(minimum, maximum)


def validate_fee(policy: FeePolicy, fee: int, estimate: VsizeEstimate | int) -> FeeBounds:
    if not isinstance(policy, FeePolicy):
        raise ValidationError("fee policy")
    if isinstance(estimate, int) and not isinstance(estimate, bool):
        estimate = VsizeEstimate(estimate, estimate)
    if not isinstance(estimate, VsizeEstimate):
        raise ValidationError("vsize")
    value = require_int(fee, "fee", 0, (1 << 64) - 1)
    try:
        bounds = fee_bounds(policy, estimate)
    except ValidationError as exc:
        raise SettlementError("fee bounds") from exc
    if value < bounds.minimum:
        raise SettlementError("fee low")
    if value > bounds.maximum:
        raise SettlementError("fee high")
    return bounds


def dust_rate(policy: FeePolicy | None) -> int:
    if policy is None:
        return _DUST_RELAY_RATE
    rate = require_int(policy.min_fee_rate_sat_vb, "min rate", 0, MAX_BTC_SATS)
    return max(rate, _DUST_RELAY_RATE)


def output_dust(amount: int, script_pubkey: bytes, policy: FeePolicy | None) -> bool:
    return is_dust(amount, script_pubkey, dust_rate(policy))


__all__ = [
    "BitcoinFeePolicy",
    "FeeBounds",
    "VsizeEstimate",
    "dust_rate",
    "dust_threshold",
    "estimate_vsize",
    "fee_bounds",
    "is_dust",
    "output_dust",
    "validate_fee",
    "vsize_bounds",
]
