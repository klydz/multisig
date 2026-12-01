from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import cast

from ..core.errors import DependencyError, SignatureError, ValidationError
from ..core.validation import require_bytes, require_sequence
from .addresses import EvmAddress
from .safe import SafeAccount

try:
    from eth_keys.datatypes import Signature as EthSignature
except ImportError as exc:
    raise DependencyError("eth-keys") from exc

SIGNATURE_LENGTH = 65
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N // 2


@dataclass(frozen=True, slots=True)
class SafeApproval:
    signature: bytes

    def __post_init__(self) -> None:
        object.__setattr__(self, "signature", normalize_signature(self.signature))

    def to_canonical(self) -> dict[str, str]:
        return {"signature": self.signature.hex()}

    def __bytes__(self) -> bytes:
        return self.signature


def _parts(signature: bytes) -> tuple[int, int, int]:
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    v = signature[64]
    if r == 0 or r >= SECP256K1_N:
        raise SignatureError("signature r")
    if s == 0 or s > SECP256K1_HALF_N:
        raise SignatureError("signature s")
    if v in (0, 1):
        v += 27
    elif v not in (27, 28):
        raise SignatureError("signature v")
    return r, s, v


def normalize_signature(signature: bytes) -> bytes:
    if type(signature) is not bytes:
        raise ValidationError("signature bytes")
    if len(signature) != SIGNATURE_LENGTH:
        raise SignatureError("signature length")
    _, _, v = _parts(signature)
    return signature[:64] + bytes([v])


def parse_signature(signature: bytes) -> SafeApproval:
    return SafeApproval(signature)


def recover_owner(
    digest: bytes,
    signature: SafeApproval | bytes,
) -> EvmAddress:
    message = require_bytes(digest, "digest", 32, 32)
    approval = signature if isinstance(signature, SafeApproval) else SafeApproval(signature)
    r, s, v = _parts(approval.signature)
    try:
        eth_signature = EthSignature(vrs=(v - 27, r, s))
        public = eth_signature.recover_public_key_from_msg_hash(message)
        checksum = cast(str, public.to_checksum_address())
    except Exception as exc:
        raise SignatureError("signature recovery") from exc
    return EvmAddress.parse(checksum)


def _items(value: object) -> tuple[SafeApproval | bytes, ...]:
    if isinstance(value, SafeApproval):
        return (value,)
    if isinstance(value, bytes):
        if value and len(value) % SIGNATURE_LENGTH == 0:
            if len(value) > 1000 * SIGNATURE_LENGTH:
                raise ValidationError("approvals length")
            return tuple(
                value[offset : offset + SIGNATURE_LENGTH]
                for offset in range(0, len(value), SIGNATURE_LENGTH)
            )
        return (value,)
    try:
        items = require_sequence(value, "approvals", 1, 1000)
    except ValidationError as exc:
        raise ValidationError("approvals") from exc
    out: list[SafeApproval | bytes] = []
    for item in items:
        if not isinstance(item, (SafeApproval, bytes)):
            raise ValidationError("approval type")
        out.append(item)
    return tuple(out)


def recover_owners(
    digest: bytes,
    signatures: Sequence[SafeApproval | bytes] | SafeApproval | bytes,
) -> tuple[EvmAddress, ...]:
    owners = []
    seen: set[str] = set()
    for item in _items(signatures):
        owner = recover_owner(digest, item)
        key = owner.value.lower()
        if key in seen:
            raise SignatureError("duplicate owner")
        seen.add(key)
        owners.append(owner)
    return tuple(owners)


def _ordered(
    digest: bytes,
    approvals: Sequence[SafeApproval | bytes] | SafeApproval | bytes,
) -> tuple[tuple[EvmAddress, SafeApproval], ...]:
    pairs: list[tuple[EvmAddress, SafeApproval]] = []
    seen: set[str] = set()
    for item in _items(approvals):
        approval = item if isinstance(item, SafeApproval) else SafeApproval(item)
        owner = recover_owner(digest, approval)
        key = owner.value.lower()
        if key in seen:
            raise SignatureError("duplicate owner")
        seen.add(key)
        pairs.append((owner, approval))
    pairs.sort(key=lambda pair: pair[0].to_bytes())
    return tuple(pairs)


def order_signatures(
    digest: bytes,
    approvals: Sequence[SafeApproval | bytes] | SafeApproval | bytes,
) -> tuple[SafeApproval, ...]:
    return tuple(approval for _, approval in _ordered(digest, approvals))


def _validated(
    safe: SafeAccount,
    digest: bytes,
    approvals: Sequence[SafeApproval | bytes] | SafeApproval | bytes,
) -> tuple[tuple[EvmAddress, SafeApproval], ...]:
    if not isinstance(safe, SafeAccount):
        raise ValidationError("safe account")
    safe.validate()
    pairs = _ordered(digest, approvals)
    allowed = {owner.value.lower() for owner in safe.owners}
    for owner, _ in pairs:
        if owner.value.lower() not in allowed:
            raise SignatureError("owner unknown")
    if len(pairs) < safe.threshold:
        raise SignatureError("threshold")
    return pairs


def validate_approvals(
    safe: SafeAccount,
    digest: bytes,
    approvals: Sequence[SafeApproval | bytes] | SafeApproval | bytes,
) -> tuple[EvmAddress, ...]:
    return tuple(owner for owner, _ in _validated(safe, digest, approvals))


def approval_bytes(
    safe: SafeAccount,
    digest: bytes,
    approvals: Sequence[SafeApproval | bytes] | SafeApproval | bytes,
) -> bytes:
    pairs = _validated(safe, digest, approvals)
    return b"".join(approval.signature for _, approval in pairs)


__all__ = [
    "SECP256K1_HALF_N",
    "SECP256K1_N",
    "SIGNATURE_LENGTH",
    "SafeApproval",
    "approval_bytes",
    "normalize_signature",
    "order_signatures",
    "parse_signature",
    "recover_owner",
    "recover_owners",
    "validate_approvals",
]
