from __future__ import annotations

from dataclasses import dataclass
from typing import Any, cast

from ..core.errors import DependencyError, NetworkMismatchError, ValidationError
from ..core.validation import require_bytes, require_str
from .keys import BitcoinChain, BitcoinNetwork, network_data

try:
    from embit.script import Script
except ImportError as exc:
    raise DependencyError("embit") from exc

_ADDRESS_TYPES = frozenset({"p2pkh", "p2sh", "p2wpkh", "p2wsh", "p2tr"})
_SEGWIT_TYPES = frozenset({"p2wpkh", "p2wsh", "p2tr"})


def _script(address: str) -> Any:
    text = require_str(address, "address", 14, 128, True)
    if text != text.strip():
        raise ValidationError("address space")
    lower = text.lower()
    bech32 = lower.startswith(("bc1", "tb1", "bcrt1"))
    if bech32:
        if text != text.lower() and text != text.upper():
            raise ValidationError("address case")
        text = lower
    try:
        return Script.from_address(text)
    except Exception as exc:
        raise ValidationError("address format") from exc


def address_to_script(address: str, network: BitcoinNetwork) -> bytes:
    data = network_data(network)
    script = _script(address)
    kind = script.script_type()
    if kind not in _ADDRESS_TYPES:
        raise ValidationError("address type")
    canonical = script.address(data)
    if kind in _SEGWIT_TYPES:
        if address.lower() != canonical:
            raise NetworkMismatchError("address network")
    elif address != canonical:
        raise NetworkMismatchError("address network")
    return cast(bytes, script.data)


def script_to_address(script_pubkey: bytes, network: BitcoinNetwork) -> str:
    data = network_data(network)
    raw = require_bytes(script_pubkey, "script pubkey", minimum=1, maximum=10000)
    try:
        script = Script(raw)
        kind = script.script_type()
    except Exception as exc:
        raise ValidationError("script format") from exc
    if kind not in _ADDRESS_TYPES:
        raise ValidationError("script type")
    address = cast(str, script.address(data))
    if address_to_script(address, network) != raw:
        raise ValidationError("script round trip")
    return address


@dataclass(frozen=True, slots=True)
class BtcPayout:
    address: str
    network: BitcoinNetwork
    script_pubkey: bytes

    def __post_init__(self) -> None:
        network_data(self.network)
        require_bytes(self.script_pubkey, "script pubkey", minimum=1, maximum=10000)
        require_str(self.address, "address", 14, 128, True)
        script = address_to_script(self.address, self.network)
        if script != self.script_pubkey:
            raise ValidationError("payout script")
        canonical = script_to_address(script, self.network)
        object.__setattr__(self, "address", canonical)

    @classmethod
    def from_address(cls, address: str, network: BitcoinNetwork) -> BtcPayout:
        return cls(address, network, address_to_script(address, network))

    @property
    def chain(self) -> BitcoinChain:
        return BitcoinChain(self.network)

    def display(self) -> str:
        return self.address

    def validate(self) -> None:
        script = address_to_script(self.address, self.network)
        if script != self.script_pubkey:
            raise ValidationError("payout script")

    def to_canonical(self) -> dict[str, object]:
        return {
            "address": self.address,
            "network": self.network.value,
            "script_pubkey": self.script_pubkey,
        }


__all__ = ["BtcPayout", "address_to_script", "script_to_address"]
