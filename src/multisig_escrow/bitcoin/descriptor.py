from __future__ import annotations

from collections.abc import Sequence
from typing import cast

from ..core.errors import DependencyError, ParserError, ValidationError
from ..core.validation import require_bool, require_int, require_str
from .keys import BitcoinNetwork, BtcSigner, network_data

try:
    from embit import ec
    from embit import script as _script
    from embit.descriptor import Descriptor
    from embit.descriptor import checksum as _checksum
except ImportError as exc:
    raise DependencyError("embit") from exc


def sort_public_keys(keys: Sequence[bytes]) -> tuple[bytes, ...]:
    out: list[bytes] = []
    seen: set[bytes] = set()
    for key in keys:
        if type(key) is not bytes or len(key) != 33 or key[0] not in (2, 3):
            raise ValidationError("public key")
        try:
            ec.PublicKey.parse(key)
        except Exception as exc:
            raise ValidationError("public key") from exc
        if key in seen:
            raise ValidationError("public key duplicate")
        seen.add(key)
        out.append(key)
    if not out:
        raise ValidationError("public keys")
    return tuple(sorted(out))


def build_multisig_descriptor(
    threshold: int,
    signers: tuple[BtcSigner, ...],
    wrapped: bool = False,
) -> str:
    count = require_int(threshold, "threshold", 2, 15)
    if len(signers) < count or len(signers) > 15:
        raise ValidationError("signer count")
    keys = []
    for signer in signers:
        if not isinstance(signer, BtcSigner):
            raise ValidationError("signer type")
        keys.append(signer.descriptor_key())
    if len(set(keys)) != len(keys):
        raise ValidationError("signer duplicate")
    body = f"wsh(sortedmulti({count},{','.join(keys)}))"
    if require_bool(wrapped, "wrapped"):
        body = f"sh({body})"
    try:
        Descriptor.from_string(body)
    except Exception as exc:
        raise ValidationError("descriptor") from exc
    return body


def _body(descriptor: str) -> str:
    text = require_str(descriptor, "descriptor", 1, 100000, True)
    body, marker, tail = text.partition("#")
    if marker and len(tail) != 8:
        raise ValidationError("checksum length")
    return body


def descriptor_checksum(descriptor: str) -> str:
    body = _body(descriptor)
    try:
        return cast(str, _checksum.checksum(body))
    except Exception as exc:
        raise ValidationError("descriptor checksum") from exc


def with_checksum(descriptor: str) -> str:
    body = _body(descriptor)
    try:
        return cast(str, _checksum.add_checksum(body))
    except Exception as exc:
        raise ValidationError("descriptor checksum") from exc


def validate_descriptor_checksum(descriptor: str) -> str:
    text = require_str(descriptor, "descriptor", 1, 100000, True)
    body, marker, tail = text.partition("#")
    if marker != "#":
        raise ValidationError("checksum missing")
    if len(tail) != 8:
        raise ValidationError("checksum length")
    expected = descriptor_checksum(body)
    if tail != expected:
        raise ValidationError("checksum mismatch")
    return body


def parse_descriptor(descriptor: str, require_checksum: bool = True) -> Descriptor:
    body = validate_descriptor_checksum(descriptor) if require_checksum else _body(descriptor)
    try:
        return cast(Descriptor, Descriptor.from_string(body))
    except Exception as exc:
        raise ParserError("descriptor parse") from exc


def _derived_public_keys(desc: Descriptor) -> tuple[bytes, ...]:
    if not desc.is_basic_multisig or not desc.wsh:
        raise ValidationError("descriptor policy")
    keys: list[bytes] = []
    seen: set[bytes] = set()
    for key in desc.keys:
        if not key.is_extended:
            public = cast(bytes, key.key.sec())
        elif key.allowed_derivation is None:
            public = cast(bytes, key.key.get_public_key().sec())
        else:
            indexes = key.allowed_derivation.indexes
            if any(isinstance(index, list) or index is None for index in indexes):
                raise ValidationError("descriptor wildcard")
            if any(index >= (1 << 31) for index in indexes):
                raise ValidationError("descriptor hardened")
            public = cast(bytes, key.key.derive(indexes).get_public_key().sec())
        if len(public) != 33 or public[0] not in (2, 3):
            raise ValidationError("public key")
        if public in seen:
            raise ValidationError("public key duplicate")
        seen.add(public)
        keys.append(public)
    return tuple(keys)


def _witness_script(desc: Descriptor) -> bytes:
    keys = _derived_public_keys(desc)
    if desc.is_sorted:
        keys = sort_public_keys(keys)
    threshold = int(desc.miniscript.args[0].num)
    if threshold < 1 or threshold > len(keys) or len(keys) > 16:
        raise ValidationError("threshold")
    raw = bytes([0x50 + threshold])
    raw += b"".join(bytes([len(key)]) + key for key in keys)
    raw += bytes([0x50 + len(keys), 0xAE])
    return raw


def _script_pubkey(desc: Descriptor) -> bytes:
    witness = _witness_script(desc)
    redeem = _script.p2wsh(_script.Script(witness))
    return cast(bytes, (_script.p2sh(redeem) if desc.sh else redeem).data)


def descriptor_script_pubkey(descriptor: str, require_checksum: bool = True) -> bytes:
    return _script_pubkey(parse_descriptor(descriptor, require_checksum))


def descriptor_address(
    descriptor: str,
    network: BitcoinNetwork,
    require_checksum: bool = True,
) -> str:
    raw = descriptor_script_pubkey(descriptor, require_checksum)
    return cast(str, _script.Script(raw).address(network_data(network)))


def descriptor_witness_script(descriptor: str, require_checksum: bool = True) -> bytes:
    return _witness_script(parse_descriptor(descriptor, require_checksum))


def descriptor_redeem_script(descriptor: str, require_checksum: bool = True) -> bytes | None:
    desc = parse_descriptor(descriptor, require_checksum)
    if not desc.sh:
        return None
    return cast(bytes, _script.p2wsh(_script.Script(_witness_script(desc))).data)


def witness_script_script_pubkey(witness_script: bytes, wrapped: bool = False) -> bytes:
    if not isinstance(witness_script, bytes) or not 1 <= len(witness_script) <= 10000:
        raise ValidationError("witness script")
    wsh = _script.p2wsh(_script.Script(witness_script))
    return cast(bytes, (_script.p2sh(wsh) if wrapped else wsh).data)


def witness_script_redeem_script(witness_script: bytes, wrapped: bool = False) -> bytes | None:
    if not isinstance(witness_script, bytes) or not 1 <= len(witness_script) <= 10000:
        raise ValidationError("witness script")
    if not wrapped:
        return None
    return cast(bytes, _script.p2wsh(_script.Script(witness_script)).data)


def witness_script_address(
    witness_script: bytes,
    network: BitcoinNetwork,
    wrapped: bool = False,
) -> str:
    raw = witness_script_script_pubkey(witness_script, wrapped)
    return cast(str, _script.Script(raw).address(network_data(network)))


__all__ = [
    "build_multisig_descriptor",
    "descriptor_address",
    "descriptor_checksum",
    "descriptor_redeem_script",
    "descriptor_script_pubkey",
    "descriptor_witness_script",
    "parse_descriptor",
    "sort_public_keys",
    "validate_descriptor_checksum",
    "with_checksum",
    "witness_script_address",
    "witness_script_redeem_script",
    "witness_script_script_pubkey",
]
