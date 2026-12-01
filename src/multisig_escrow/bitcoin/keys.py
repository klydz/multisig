from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, cast

from ..core.capabilities import ChainFamily
from ..core.errors import DependencyError, NetworkMismatchError, ValidationError
from ..core.ids import EscrowId, SignerId
from ..core.validation import require_bytes, require_str

try:
    from embit import bip32
    from embit.networks import NETWORKS
except ImportError as exc:
    raise DependencyError("embit") from exc

_HARDENED = 1 << 31
_MAX_DEPTH = 255
_ESCROW_INDEX_DOMAIN = b"multisig.bitcoin.escrow-index.v1"


def escrow_derivation_path(escrow_id: EscrowId) -> tuple[int, int]:
    if not isinstance(escrow_id, EscrowId):
        raise ValidationError("escrow id")
    digest = hashlib.sha256(_ESCROW_INDEX_DOMAIN + escrow_id.value).digest()
    first = int.from_bytes(digest[:4], "big") & 0x7FFFFFFF
    second = int.from_bytes(digest[4:8], "big") & 0x7FFFFFFF
    return first, second


def escrow_derivation_index(escrow_id: EscrowId) -> int:
    return escrow_derivation_path(escrow_id)[0]


class BitcoinNetwork(StrEnum):
    MAINNET = "mainnet"
    TESTNET = "testnet"
    SIGNET = "signet"
    REGTEST = "regtest"


_NETWORKS = {
    BitcoinNetwork.MAINNET: NETWORKS["main"],
    BitcoinNetwork.TESTNET: NETWORKS["test"],
    BitcoinNetwork.SIGNET: NETWORKS["signet"],
    BitcoinNetwork.REGTEST: NETWORKS["regtest"],
}


def network_data(network: BitcoinNetwork) -> dict[str, object]:
    if not isinstance(network, BitcoinNetwork):
        raise ValidationError("network")
    return cast(dict[str, object], _NETWORKS[network])


@dataclass(frozen=True, slots=True)
class BitcoinChain:
    network: BitcoinNetwork

    def __post_init__(self) -> None:
        network_data(self.network)

    @classmethod
    def mainnet(cls) -> BitcoinChain:
        return cls(BitcoinNetwork.MAINNET)

    @classmethod
    def testnet(cls) -> BitcoinChain:
        return cls(BitcoinNetwork.TESTNET)

    @classmethod
    def signet(cls) -> BitcoinChain:
        return cls(BitcoinNetwork.SIGNET)

    @classmethod
    def regtest(cls) -> BitcoinChain:
        return cls(BitcoinNetwork.REGTEST)

    @property
    def kind(self) -> str:
        return "bitcoin"

    @property
    def family(self) -> ChainFamily:
        return ChainFamily.BITCOIN

    def to_canonical(self) -> dict[str, object]:
        return {"kind": self.kind, "network": self.network.value}


def _parse_path(value: str, field: str, allow_hardened: bool) -> tuple[int, ...]:
    text = require_str(value, field, 0, 512)
    if text in ("", "m"):
        return ()
    if text.startswith("m/"):
        text = text[2:]
    if not text or text.endswith("/") or "//" in text:
        raise ValidationError(f"{field} format")
    out: list[int] = []
    for part in text.split("/"):
        if not part:
            raise ValidationError(f"{field} format")
        hardened = part.endswith("'") or part.endswith("h")
        if hardened:
            part = part[:-1]
        if not part.isascii() or not part.isdigit():
            raise ValidationError(f"{field} format")
        index = int(part)
        if index >= _HARDENED:
            raise ValidationError(f"{field} range")
        if hardened:
            if not allow_hardened:
                raise ValidationError(f"{field} hardened")
            index += _HARDENED
        out.append(index)
        if len(out) > _MAX_DEPTH:
            raise ValidationError(f"{field} depth")
    return tuple(out)


def _format_path(path: tuple[int, ...]) -> str:
    parts = []
    for index in path:
        if index >= _HARDENED:
            parts.append(f"{index - _HARDENED}'")
        else:
            parts.append(str(index))
    return "/".join(parts)


def _parse_xpub(xpub: str, network: BitcoinNetwork) -> Any:
    text = require_str(xpub, "xpub", 100, 120, True)
    try:
        key = bip32.HDKey.from_base58(text)
    except (ValueError, TypeError) as exc:
        raise ValidationError("xpub format") from exc
    if key.is_private:
        raise ValidationError("xpub private")
    data = network_data(network)
    if key.version != data["xpub"]:
        raise NetworkMismatchError("xpub network")
    return key


@dataclass(frozen=True, slots=True)
class BtcSigner:
    xpub: str
    fingerprint: bytes
    origin_path: str
    derive_path: str
    network: BitcoinNetwork
    signer_id: SignerId | None = None

    def __post_init__(self) -> None:
        network_data(self.network)
        if self.signer_id is not None and not isinstance(self.signer_id, SignerId):
            raise ValidationError("signer id")
        require_bytes(self.fingerprint, "fingerprint", 4)
        origin = _parse_path(self.origin_path, "origin path", True)
        derive = _parse_path(self.derive_path, "derive path", False)
        if len(origin) + len(derive) > _MAX_DEPTH:
            raise ValidationError("path depth")
        key = _parse_xpub(self.xpub, self.network)
        if key.depth + len(derive) > _MAX_DEPTH:
            raise ValidationError("path depth")
        if origin and key.depth != len(origin):
            raise ValidationError("origin path depth")
        if not origin and self.fingerprint != key.my_fingerprint:
            raise ValidationError("fingerprint")

    @classmethod
    def from_xpub(
        cls,
        xpub: str,
        fingerprint: bytes,
        origin_path: str,
        derive_path: str,
        network: BitcoinNetwork,
        signer_id: SignerId | None = None,
    ) -> BtcSigner:
        return cls(xpub, fingerprint, origin_path, derive_path, network, signer_id)

    def public_key(self) -> bytes:
        key = _parse_xpub(self.xpub, self.network)
        derive = _parse_path(self.derive_path, "derive path", False)
        child = key.derive(derive)
        return cast(bytes, child.get_public_key().sec())

    def descriptor_key(self) -> str:
        origin = _parse_path(self.origin_path, "origin path", True)
        derive = _parse_path(self.derive_path, "derive path", False)
        prefix = f"[{self.fingerprint.hex()}"
        if origin:
            prefix += f"/{_format_path(origin)}"
        prefix += "]"
        suffix = f"/{_format_path(derive)}" if derive else ""
        return f"{prefix}{self.xpub}{suffix}"

    def derivation_path(self) -> tuple[int, ...]:
        origin = _parse_path(self.origin_path, "origin path", True)
        derive = _parse_path(self.derive_path, "derive path", False)
        return origin + derive

    def to_canonical(self) -> dict[str, object]:
        origin = _parse_path(self.origin_path, "origin path", True)
        derive = _parse_path(self.derive_path, "derive path", False)
        data: dict[str, object] = {
            "xpub": self.xpub,
            "fingerprint": self.fingerprint.hex(),
            "origin_path": _format_path(origin),
            "derive_path": _format_path(derive),
            "network": self.network.value,
        }
        if self.signer_id is not None:
            data["signer_id"] = self.signer_id.value
        return data


__all__ = [
    "BitcoinChain",
    "BitcoinNetwork",
    "BtcSigner",
    "escrow_derivation_index",
    "escrow_derivation_path",
    "network_data",
]
