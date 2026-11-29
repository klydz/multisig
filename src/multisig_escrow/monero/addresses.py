from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ..core.capabilities import ChainFamily
from ..core.errors import DependencyError, ValidationError
from ..core.validation import require_bytes, require_hash, require_str

_BASE58_TEXT = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58 = frozenset(_BASE58_TEXT)
_BASE58_INDEX = {char: index for index, char in enumerate(_BASE58_TEXT)}
_ADDRESS_LENGTH = 95
_ADDRESS_BYTES = 69
_BLOCK_CHARS = 11
_BLOCK_BYTES = 8
_LAST_BLOCK_SIZES = {2: 1, 3: 2, 5: 3, 6: 4, 7: 5, 9: 6, 10: 7, 11: 8}


class MoneroNetwork(StrEnum):
    MAINNET = "mainnet"
    STAGENET = "stagenet"
    TESTNET = "testnet"


_PREFIXES = {
    MoneroNetwork.MAINNET: frozenset({18, 42}),
    MoneroNetwork.TESTNET: frozenset({53, 63}),
    MoneroNetwork.STAGENET: frozenset({24, 36}),
}


@dataclass(frozen=True, slots=True)
class MoneroAddress:
    network: MoneroNetwork
    public_spend_key: bytes
    public_view_key: bytes
    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.network, MoneroNetwork):
            raise ValidationError("monero network")
        object.__setattr__(
            self,
            "public_spend_key",
            require_bytes(self.public_spend_key, "monero spend key", 32),
        )
        object.__setattr__(
            self,
            "public_view_key",
            require_bytes(self.public_view_key, "monero view key", 32),
        )
        value = require_str(self.value, "monero address", _ADDRESS_LENGTH, _ADDRESS_LENGTH, True)
        if any(char not in _BASE58 for char in value):
            raise ValidationError("monero address base58")
        raw = _decode_base58(value)
        if raw[0] not in _PREFIXES[self.network]:
            raise ValidationError("monero address prefix")
        if (
            raw[1:33] != self.public_spend_key
            or raw[33:65] != self.public_view_key
        ):
            raise ValidationError("monero address keys")
        try:
            from Crypto.Hash import keccak
        except ImportError as exc:
            raise DependencyError("keccak") from exc
        checksum = keccak.new(digest_bits=256, data=raw[:65]).digest()[:4]
        if checksum != raw[65:]:
            raise ValidationError("monero address checksum")
        object.__setattr__(self, "value", value)

    def to_canonical(self) -> dict[str, object]:
        return {
            "network": self.network.value,
            "public_spend_key": self.public_spend_key.hex(),
            "public_view_key": self.public_view_key.hex(),
            "value": self.value,
        }


def _decode_block(block: str, size: int) -> bytes:
    value = 0
    for char in block:
        value = value * 58 + _BASE58_INDEX[char]
    if value >= 1 << (8 * size):
        raise ValidationError("monero address base58 block")
    return value.to_bytes(size, "big")


def _decode_base58(value: str) -> bytes:
    full, remainder = divmod(len(value), _BLOCK_CHARS)
    out = bytearray()
    for index in range(full):
        out.extend(
            _decode_block(
                value[index * _BLOCK_CHARS : (index + 1) * _BLOCK_CHARS],
                _BLOCK_BYTES,
            )
        )
    if remainder:
        out.extend(
            _decode_block(
                value[full * _BLOCK_CHARS :],
                _LAST_BLOCK_SIZES[remainder],
            )
        )
    return bytes(out)


@dataclass(frozen=True, slots=True)
class MoneroChain:
    network: MoneroNetwork
    genesis_hash: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.network, MoneroNetwork):
            raise ValidationError("monero network")
        genesis = require_hash(self.genesis_hash, "monero genesis")
        if genesis == b"\x00" * 32:
            raise ValidationError("monero genesis zero")
        object.__setattr__(self, "genesis_hash", genesis)

    @property
    def kind(self) -> str:
        return "monero"

    @property
    def family(self) -> ChainFamily:
        return ChainFamily.MONERO

    @property
    def chain_id(self) -> str:
        return f"monero:{self.network.value}"

    def to_canonical(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "network": self.network.value,
            "genesis_hash": self.genesis_hash.hex(),
        }


__all__ = ["MoneroAddress", "MoneroChain", "MoneroNetwork"]
