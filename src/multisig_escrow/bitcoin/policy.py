from __future__ import annotations

from dataclasses import dataclass

from ..core.errors import NetworkMismatchError, PolicyError, ValidationError
from ..core.terms import FeePolicy
from ..core.validation import require_bool, require_int, require_sequence
from .descriptor import (
    build_multisig_descriptor,
    descriptor_address,
    descriptor_redeem_script,
    descriptor_script_pubkey,
    descriptor_witness_script,
    witness_script_address,
    witness_script_redeem_script,
    witness_script_script_pubkey,
)
from .descriptor import (
    descriptor_checksum as compute_descriptor_checksum,
)
from .keys import BitcoinChain, BitcoinNetwork, BtcSigner, network_data
from .timelock import TimelockRefund, build_timelock_script


@dataclass(frozen=True, slots=True)
class BitcoinPolicy:
    threshold: int
    signers: tuple[BtcSigner, ...]
    network: BitcoinNetwork
    wrapped: bool = False
    timelock: TimelockRefund | None = None
    fee_policy: FeePolicy | None = None

    def __post_init__(self) -> None:
        network_data(self.network)
        signers = require_sequence(self.signers, "signers", 2, 15)
        out: list[BtcSigner] = []
        keys: set[bytes] = set()
        ids: set[str] = set()
        for signer in signers:
            if not isinstance(signer, BtcSigner):
                raise ValidationError("signer type")
            if signer.network != self.network:
                raise NetworkMismatchError("signer network")
            public = signer.public_key()
            if public in keys:
                raise PolicyError("key duplicate")
            keys.add(public)
            if signer.signer_id is not None:
                if signer.signer_id.value in ids:
                    raise PolicyError("signer id duplicate")
                ids.add(signer.signer_id.value)
            out.append(signer)
        try:
            threshold = require_int(self.threshold, "threshold", 2, 15)
        except ValidationError as exc:
            raise PolicyError("threshold") from exc
        if threshold > len(out):
            raise PolicyError("threshold size")
        wrapped = require_bool(self.wrapped, "wrapped")
        timelock = self.timelock
        if timelock is not None:
            if not isinstance(timelock, TimelockRefund):
                raise ValidationError("timelock type")
            matches = [signer for signer in out if signer.signer_id == timelock.refund_signer_id]
            if len(matches) != 1:
                raise PolicyError("refund signer")
        fee_policy = self.fee_policy
        if fee_policy is not None and not isinstance(fee_policy, FeePolicy):
            raise ValidationError("fee policy")
        object.__setattr__(self, "signers", tuple(out))
        object.__setattr__(self, "threshold", threshold)
        object.__setattr__(self, "wrapped", wrapped)
        object.__setattr__(self, "timelock", timelock)
        object.__setattr__(self, "fee_policy", fee_policy)

    @property
    def chain(self) -> BitcoinChain:
        return BitcoinChain(self.network)

    def descriptor_body(self) -> str | None:
        if self.timelock is not None:
            return None
        return build_multisig_descriptor(self.threshold, self.signers, self.wrapped)

    def descriptor(self) -> str | None:
        body = self.descriptor_body()
        if body is None:
            return None
        return f"{body}#{compute_descriptor_checksum(body)}"

    def descriptor_checksum(self) -> str | None:
        body = self.descriptor_body()
        if body is None:
            return None
        return compute_descriptor_checksum(body)

    def timelock_signer(self) -> BtcSigner:
        timelock = self.timelock
        if timelock is None:
            raise PolicyError("timelock missing")
        matches = [
            signer for signer in self.signers if signer.signer_id == timelock.refund_signer_id
        ]
        if len(matches) != 1:
            raise PolicyError("refund signer")
        return matches[0]

    def witness_script(self) -> bytes:
        if self.timelock is not None:
            return build_timelock_script(
                self.threshold,
                tuple(signer.public_key() for signer in self.signers),
                self.timelock.sequence(),
                self.timelock_signer().public_key(),
            )
        descriptor = self.descriptor()
        if descriptor is None:
            raise PolicyError("descriptor")
        return descriptor_witness_script(descriptor)

    def redeem_script(self) -> bytes | None:
        if self.timelock is not None:
            return witness_script_redeem_script(self.witness_script(), self.wrapped)
        descriptor = self.descriptor()
        if descriptor is None:
            raise PolicyError("descriptor")
        return descriptor_redeem_script(descriptor)

    def script_pubkey(self) -> bytes:
        if self.timelock is not None:
            return witness_script_script_pubkey(self.witness_script(), self.wrapped)
        descriptor = self.descriptor()
        if descriptor is None:
            raise PolicyError("descriptor")
        return descriptor_script_pubkey(descriptor)

    def address(self) -> str:
        if self.timelock is not None:
            return witness_script_address(self.witness_script(), self.network, self.wrapped)
        descriptor = self.descriptor()
        if descriptor is None:
            raise PolicyError("descriptor")
        return descriptor_address(descriptor, self.network)

    def summary(self) -> str:
        return f"{self.threshold} of {len(self.signers)} {self.address()}"

    def to_canonical(self) -> dict[str, object]:
        return {
            "threshold": self.threshold,
            "signers": [signer.to_canonical() for signer in self.signers],
            "network": self.network.value,
            "wrapped": self.wrapped,
            "timelock": self.timelock.to_canonical() if self.timelock is not None else None,
            "fee_policy": self.fee_policy.to_canonical() if self.fee_policy is not None else None,
        }


__all__ = ["BitcoinPolicy"]
